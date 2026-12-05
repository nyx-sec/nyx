#include <stdio.h>

#ifndef NO_CONFIG
int config_read_after_close(const char *path)
{
	char line[64];
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	fclose(f);
	fgets(line, sizeof line, f);
	return 0;
}
#endif
