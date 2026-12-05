#include <cstdio>
#include <cstring>

void copy_padding()
{
    char *pad = new char[100];
    char out[64];
    std::memset(pad, '=', 60);
    pad[60] = '\0';
    std::memcpy(out, pad, std::strlen(pad) + 1);
    std::puts(out);
    delete[] pad;
}

// A lambda can write the buffer through its capture.
void copy_after_lambda()
{
    char text[64] = "much longer than eight bytes";
    char out[8];
    auto cut = [&]() { text[2] = '\0'; };
    cut();
    std::memcpy(out, text, std::strlen(text) + 1);
    std::puts(out);
}
