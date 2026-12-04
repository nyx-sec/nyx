#include <stdlib.h>
#include <string.h>

struct item {
	int id;
	char name[16];
};

void keep(void *p);

/* A freed pointer handed to a call, as is or as an element address, or
   returned to the caller. */

void hand_on(const char *s)
{
	char *copy = malloc(strlen(s) + 1);
	if (!copy)
		return;
	strcpy(copy, s);
	free(copy);
	keep(copy);
}

void hand_on_element(void)
{
	struct item *list = calloc(4, sizeof(*list));
	if (!list)
		return;
	free(list);
	keep(&list[1]);
}

char *give_back(void)
{
	char *buf = malloc(32);
	if (!buf)
		return NULL;
	buf[0] = '\0';
	free(buf);
	return buf;
}
