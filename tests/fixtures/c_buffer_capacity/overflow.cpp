#include <cstring>

class Pair {
public:
    int first;
    int second;
};

void copy_pairs(const Pair *src)
{
    Pair *pairs = new Pair[4];
    memcpy(pairs, src, 8 * sizeof(Pair)); // VULN
    delete[] pairs;
}

void fill_chars()
{
    char *text = new char[10];
    for (size_t i = 0; i < 32; i++) {
        text[i] = 'a'; // VULN
    }
    delete[] text;
}
