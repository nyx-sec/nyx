#include <archive.h>
#include <archive_entry.h>

int extract_all(struct archive *a, const volatile int *stop)
{
    struct archive_entry *entry;
    int flags = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM;
    while (!*stop && archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (archive_read_extract(a, entry, flags) != ARCHIVE_OK)
            return -1;
    }
    return 0;
}
