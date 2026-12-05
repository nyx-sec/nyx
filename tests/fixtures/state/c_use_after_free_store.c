#include <stdlib.h>

struct item {
	int id;
};

void keep(void *p);

/* A store into a freed buffer, a read in the second operand of `&&` and a
   read inside a switch case use freed memory, the last one at the read.
   Handing the pointer on is reported once: a macro or a C++ reference
   parameter may store a new pointer into it. */

void store_element(int i)
{
	char *buf = malloc(64);
	if (!buf)
		return;
	buf[0] = 'a';
	free(buf);
	buf[i] = 'b';
}

int read_in_operand(int ready)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return 0;
	it->id = 1;
	free(it);
	if (ready && it->id)
		return 1;
	return 0;
}

int hand_on_then_read(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return 0;
	free(it);
	keep(it);
	return it->id;
}

void hand_on_in_loop(int n)
{
	int i;
	char *name = malloc(8);
	if (!name)
		return;
	free(name);
	for (i = 0; i < n; i++)
		keep(name);
}

int read_in_case(int k)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return 0;
	free(it);
	switch (k) {
	case 1:
		k = 2;
		return it->id;
	default:
		return 0;
	}
}
