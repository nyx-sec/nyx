#include <stdlib.h>
#include <stdalign.h>
#include <stddef.h>

struct item {
	int id;
	struct item *next;
	char *label;
};

struct item *next_item(void);
void show(int v);
void keep(void *p);
void load(struct item **out);

#define SAFE_FREE(p)         \
	do {                     \
		free(p);             \
		(p) = NULL;          \
	} while (0)

/* Every read below happens after the pointer took a new value, on a path
   where it was not freed, or reads no memory. */

void rebound_from_call(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	free(it);
	it = next_item();
	show(it->id);
}

void nulled_then_checked(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	free(it);
	it = NULL;
	if (it)
		show(it->id);
	keep(it);
}

void freed_on_one_branch(int fail)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	if (fail) {
		free(it);
		return;
	}
	show(it->id);
	free(it);
}

void rebound_from_other(void)
{
	struct item *it = malloc(sizeof(*it));
	struct item *other = next_item();
	if (!it)
		return;
	free(it);
	it = other;
	show(it->id);
}

void reuse_buffer(int rounds)
{
	int i;
	char *buf;
	for (i = 0; i < rounds; i++) {
		buf = malloc(16);
		if (!buf)
			return;
		buf[0] = 'x';
		keep(buf);
		free(buf);
	}
}

void member_freed_owner_read(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	it->label = malloc(8);
	free(it->label);
	show(it->id);
	free(it);
}

void sizes_of_freed(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	free(it);
	show((int)(sizeof(*it) + sizeof it->id + alignof(struct item) +
		   offsetof(struct item, next)));
}

void address_after_free(void)
{
	struct item *it = malloc(sizeof(*it));
	struct item **slot;
	if (!it)
		return;
	free(it);
	slot = &it->next;
	it = NULL;
	(void)slot;
}

void reloaded_through_address(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	free(it);
	load(&it);
	show(it->id);
	free(it);
}

void freed_by_macro(void)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	SAFE_FREE(it);
	if (it)
		show(it->id);
	keep(it);
}

static void release_when(struct item *it, int done)
{
	if (done)
		free(it);
}

void freed_on_some_paths_by_callee(int done)
{
	struct item *it = malloc(sizeof(*it));
	if (!it)
		return;
	release_when(it, done);
	if (!done)
		show(it->id);
}
