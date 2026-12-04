#include <stdlib.h>

struct item {
	int id;
};

struct item *next_item(void);

/* The pointer read at the end is not the freed one: a local of the same
   name shadowed it inside the loop, or it was rebound on the only path that
   reads it. */

int shadowed_in_loop(struct item *it, int n)
{
	int i, sum = 0;
	for (i = 0; i < n; i++) {
		struct item *it = malloc(sizeof(*it));
		if (!it)
			return sum;
		it->id = i;
		sum += it->id;
		free(it);
	}
	return sum + it->id;
}

int rebound_when_needed(int need)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return 0;
	free(it);
	if (need)
		it = next_item();
	if (need)
		return it->id;
	return 0;
}
