#include <cstring>

class Pair {
public:
    int first;
    int second;
};

void copy_pairs(const Pair *src)
{
    Pair *pairs = new Pair[8];
    memcpy(pairs, src, 8 * sizeof(Pair));
    delete[] pairs;
}

void fill_chars()
{
    char *text = new char[32];
    for (size_t i = 0; i < 32; i++) {
        text[i] = 'a';
    }
    delete[] text;
}

void grow(char *&buf);

/* A reference parameter can point the buffer at a larger one. */
void copy_after_grow(const char *src)
{
    char small[8];
    char *buf = small;
    grow(buf);
    memcpy(buf, src, 64);
}
