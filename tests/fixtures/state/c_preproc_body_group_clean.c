#include <stdlib.h>
#include <stdio.h>

/* A group inside the body picks one of two closes, so only one runs. */

void body_close_by_mode(const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return;
#ifdef CLOSE_EARLY
	fclose(f);
#else
	fputs("x", f);
	fclose(f);
#endif
}

#ifdef HAVE_POOL
void body_pool_release(void)
{
	char *p = malloc(16);
#if POOL_DEBUG
	free(p);
#elif POOL_TRACE
	free(p);
#else
	free(p);
#endif
}
#endif

/* Two definitions of one function in alternative arms.  Lookups by name
   may mix them, so neither is judged on its own. */
#ifdef HAVE_ARENA
void body_scratch_release(void)
{
	char *p = malloc(16);
	free(p);
}
#else
void body_scratch_release(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif
