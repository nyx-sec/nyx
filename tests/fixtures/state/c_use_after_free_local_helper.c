#include <stdio.h>
#include <stdlib.h>

/* Handing a freed pointer to a function this file defines uses the freed
   block when that function reads through the parameter, tests and then
   reads it, reads it only in some builds, or has another definition that
   reads it. */

static void show(const char *s)
{
	printf("%s\n", s);
}

static void show_if_set(const char *s)
{
	if (s != NULL)
		puts(s);
}

static void trace(const char *s)
{
#ifdef TRACE
	puts(s);
#endif
}

#ifdef VERBOSE
static void report(const char *s)
{
	puts(s);
}
#else
static void report(const char *s)
{
	(void)s;
}
#endif

void show_freed(void)
{
	char *name = malloc(8);
	if (!name)
		return;
	name[0] = '\0';
	free(name);
	show(name);
}

void show_freed_if_set(void)
{
	char *name = malloc(8);
	if (!name)
		return;
	free(name);
	show_if_set(name);
}

void trace_freed(void)
{
	char *name = malloc(8);
	if (!name)
		return;
	free(name);
	trace(name);
}

void report_freed(void)
{
	char *name = malloc(8);
	if (!name)
		return;
	free(name);
	report(name);
}
