#include <stdlib.h>

/* A freed pointer stored in an array or a struct and handed on with it is
   freed again by a callee that frees the stored element; a callee that
   never loads the element leaves it alone. */

struct lt_holder {
	char *first;
	char *second;
};

static void lt_release_slot(char **slots)
{
	char *p = slots[2];
	free(p);
}

static void lt_release_first(struct lt_holder h)
{
	char *p = h.first;
	free(p);
}

void lt_array_freed_twice(void)
{
	char *slots[5];
	char *p = malloc(8);
	free(p);
	slots[2] = p;
	lt_release_slot(slots);
}

void lt_struct_freed_twice(void)
{
	struct lt_holder h;
	char *p = malloc(8);
	free(p);
	h.first = p;
	lt_release_first(h);
}

static void lt_count_slots(char **slots)
{
	(void)slots;
}

void lt_array_handed_to_a_counter(void)
{
	char *slots[5];
	char *p = malloc(8);
	free(p);
	slots[2] = p;
	lt_count_slots(slots);
}
