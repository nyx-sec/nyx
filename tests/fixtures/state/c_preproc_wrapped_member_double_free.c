#include <stdlib.h>

struct tag_ctx {
	void *hash;
};

#ifdef HAVE_TAG
void tag_ctx_drop(void)
{
	struct tag_ctx *c = calloc(1, sizeof(*c));
	if (!c)
		return;
	free(c->hash);
	free(c->hash);
	free(c);
}
#endif
