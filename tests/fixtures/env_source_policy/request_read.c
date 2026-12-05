#include <stdlib.h>

/* A CGI server fills QUERY_STRING from the request. */
void run_query(void) {
    char *query = getenv("QUERY_STRING");
    system(query);
}
