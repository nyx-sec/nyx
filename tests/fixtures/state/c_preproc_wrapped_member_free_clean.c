#include <stdlib.h>

struct md_ctx {
	void *hash;
	char *file;
	void *store;
};

#ifdef HAVE_MD
/* Freeing a member and then the owner releases each block once. */
struct md_ctx *md_ctx_new(int n)
{
	struct md_ctx *c = malloc(sizeof(*c));
	if (!c)
		return NULL;
	c->hash = malloc(n);
	if (!c->hash) {
		free(c);
		return NULL;
	}
	if (n > 64) {
		free(c->hash);
		free(c);
		return NULL;
	}
	return c;
}

/* Two different members, then the owner. */
void md_ctx_drop(void)
{
	struct md_ctx *c = calloc(1, sizeof(*c));
	if (!c)
		return;
	free(c->store);
	free(c->file);
	free(c);
}
#endif
