#include <stdlib.h>

struct item {
	int id;
	struct item *next;
};

void show(int v);

/* Reading or writing through a pointer after `free` reads freed memory,
   also in a function that a feature guard wraps whole. */

void read_star(void)
{
	int *n = malloc(sizeof(*n));
	if (!n)
		return;
	*n = 1;
	free(n);
	show(*n);
}

void read_element(void)
{
	int *v = malloc(4 * sizeof(*v));
	if (!v)
		return;
	free(v);
	show(v[2]);
}

#ifdef WITH_ITEMS
void write_field(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	free(it);
	it->id = 7;
}
#endif
