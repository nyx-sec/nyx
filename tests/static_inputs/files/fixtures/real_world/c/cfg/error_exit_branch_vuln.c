/* The error branch prints and carries on, so the open after the check
 * runs with whatever load_config left in cfg->path. */
#include <stdio.h>
#include <stdlib.h>

struct config { char path[256]; };

int load_config(struct config *cfg);

FILE *open_data(struct config *cfg)
{
	int err = load_config(cfg);
	if (err) {
		fprintf(stderr, "cannot load config: %d\n", err);
	}
	FILE *fp = fopen(cfg->path, "r");
	return fp;
}
