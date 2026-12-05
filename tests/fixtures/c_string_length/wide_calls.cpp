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

void copy_after_callback(void (*wcscpy)(wchar_t *, const wchar_t *))
{
    wchar_t name[8] = L"";
    wchar_t out[2];
    wcscpy(name, L"alpha");
    std::wcscpy(out, name);
    ::std::wcscpy(out, L"beta"); // VULN
}

void compare_after_callback(void (*wcscmp)(wchar_t *, const wchar_t *))
{
    wchar_t name[] = L"alpha";
    wchar_t out[2];
    wcscmp(name, L"");
    ::wcscpy(out, name);
    ::wcscpy(out, L"beta"); // VULN
}

struct Caption {
    void wcscpy(wchar_t *, const wchar_t *);
    void update();
};

void Caption::update()
{
    wchar_t title[3];
    wcscpy(title, L"west");
    ::wcscpy(title, L"west"); // VULN
}

void resize_before_copy(void (*wcscpy)(wchar_t *&, wchar_t *))
{
    wchar_t label[2];
    wchar_t replacement[8];
    wchar_t *out = label;
    wcscpy(out, replacement);
    std::wcscpy(out, L"alpha");
}

void custom_allocation(wchar_t *(*malloc)(unsigned))
{
    wchar_t *out = malloc(1);
    std::wcscpy(out, L"alpha");
}

namespace app {
namespace std = labels;
void local_namespace()
{
    wchar_t out[2];
    std::wcscpy(out, L"abc");
    ::std::wcscpy(out, L"abc"); // VULN
}
}

struct Writer {
    void operator()(wchar_t *, const wchar_t *) const;
};

void local_writer(void (*render)(wchar_t *, const wchar_t *))
{
    try { throw Writer{}; }
    catch (const Writer &wcscpy) {
        wchar_t out[2];
        wcscpy(out, L"abc");
    }
#ifdef CUSTOM
    auto wcscpy = render;
#else
    using std::wcscpy;
#endif
    wchar_t out[2];
    wcscpy(out, L"abc");
    (void)sizeof(std::wcscpy(out, L"abc"));
    (void)noexcept(std::wcscpy(out, L"abc"));
}
