#include <stdlib.h>

/* No build compiles the arm of `#if 0` or the `#else` of `#if 1`. */

#if 0
void old_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#else
void live_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif

#if 1
void on_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#elif defined(HAVE_OFF)
void off_free_twice(void)
{
	char *p = malloc(16);
	free(p);
	free(p);
}
#endif
