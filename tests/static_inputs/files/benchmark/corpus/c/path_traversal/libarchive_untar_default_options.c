#include <archive.h>
#include <archive_entry.h>

int untar(struct archive *in)
{
    struct archive *ext = archive_write_disk_new();
    struct archive_entry *entry;
    archive_write_disk_set_standard_lookup(ext);
    while (archive_read_next_header(in, &entry) == ARCHIVE_OK) {
        if (archive_write_header(ext, entry) != ARCHIVE_OK)
            break;
        archive_write_finish_entry(ext);
    }
    archive_write_free(ext);
    return 0;
}
