#include <stdio.h>
#include <stdlib.h>

/* Callees that never read or free the pointer they are handed, a single
   release in the callee (also one whose name reads as a use), and a callee
   that frees its own new value of the parameter leave nothing freed twice
   or read after the free. */

static int lt_calls;

static void lt_count(char *p)
{
	lt_calls++;
}

static void lt_count_through(char **pp)
{
	lt_calls++;
}

static void lt_count_forward(char *p)
{
	lt_count(p);
}

static void lt_own_release(char *p)
{
	free(p);
}

struct lt_session {
	char *data;
};

static void lt_session_destroy(void *udata, void *obj)
{
	struct lt_session *s = obj;
	(void)udata;
	free(s->data);
	free(s);
}

static void lt_rebind_release(char *p)
{
	p = malloc(4);
	free(p);
}

void lt_freed_then_counted(void)
{
	char *p = malloc(8);
	free(p);
	lt_count(p);
	lt_count_through(&p);
	lt_count_forward(p);
}

void lt_released_once(void)
{
	char *p = malloc(8);
	lt_own_release(p);
}

void lt_rebinding_callee(void)
{
	char *p = malloc(8);
	lt_rebind_release(p);
	free(p);
}

int lt_session_create(const char *name)
{
	struct lt_session *s = calloc(1, sizeof(*s));
	if (!s)
		return 1;
	if (!name) {
		lt_session_destroy(NULL, s);
		return 2;
	}
	lt_session_destroy(NULL, s);
	return 0;
}
