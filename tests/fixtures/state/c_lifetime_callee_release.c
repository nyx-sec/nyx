#include <stdio.h>
#include <stdlib.h>

/* Callees whose effect on a parameter the caller's freed pointer meets:
   every path frees it, some paths free it, it is freed or read through
   the address the caller passes, or it is freed further down a chain. */

static void lt_release(char *p)
{
	free(p);
}

static void lt_release_if(char *p, int flag)
{
	if (flag)
		free(p);
}

static void lt_release_through(char **pp)
{
	free(*pp);
}

static void lt_print_through(char **pp)
{
	puts(*pp);
}

static void lt_forward(char *p)
{
	lt_release(p);
}

static void lt_countdown(char *p, int n)
{
	if (n > 0)
		lt_countdown(p, n - 1);
	else
		free(p);
}

void lt_freed_then_released(void)
{
	char *p = malloc(8);
	free(p);
	lt_release(p);
}

void lt_freed_then_maybe_released(int flag)
{
	char *p = malloc(8);
	free(p);
	lt_release_if(p, flag);
}

void lt_freed_then_released_through_address(void)
{
	char *p = malloc(8);
	free(p);
	lt_release_through(&p);
}

void lt_freed_then_read_through_address(void)
{
	char *p = malloc(8);
	free(p);
	lt_print_through(&p);
}

void lt_freed_then_forwarded(void)
{
	char *p = malloc(8);
	free(p);
	lt_forward(p);
}

void lt_freed_then_recursive(int n)
{
	char *p = malloc(8);
	free(p);
	lt_countdown(p, n);
}
