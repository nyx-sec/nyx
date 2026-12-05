#include <cstdio>
#include <cstring>

void copy_padding()
{
    char *pad = new char[100];
    char out[32];
    std::memset(pad, '=', 60);
    pad[60] = '\0';
    std::memcpy(out, pad, std::strlen(pad) + 1); // VULN
    std::puts(out);
    delete[] pad;
}
