/* The error branch prints and calls exit(1), which never returns, so the
 * open after the check never runs when load_config fails. */
#include <stdio.h>
#include <stdlib.h>

struct config { char path[256]; };

int load_config(struct config *cfg);

FILE *open_data(struct config *cfg)
{
	int err = load_config(cfg);
	if (err) {
		fprintf(stderr, "cannot load config: %d\n", err);
		exit(1);
	}
	FILE *fp = fopen(cfg->path, "r");
	return fp;
}
