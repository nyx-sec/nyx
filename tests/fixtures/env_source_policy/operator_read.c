#include <stdlib.h>

/* The variable is named by a literal no server fills: operator input. */
void run_tool(void) {
    char *tool = getenv("APP_TOOL");
    system(tool);
}
