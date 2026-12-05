#include <stdlib.h>
#include <stdio.h>

/* Feature guards that wrap whole functions leave each body intact. */

#ifdef HAVE_SCRATCH
void scratch_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif

#if defined(HAVE_LOG) && !defined(NO_LOG)
void log_close_twice(const char *path)
{
	FILE *f = fopen(path, "a");
	if (!f)
		return;
	fclose(f);
	fclose(f);
}
#elif defined(HAVE_SYSLOG)
void log_noop(void)
{
}
#else
void log_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif

#ifndef NO_CACHE
#ifdef HAVE_CACHE
void cache_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif
#endif
