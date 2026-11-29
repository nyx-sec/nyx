#include <archive.h>
#include <archive_entry.h>

/* Mirrors a local directory tree: the entries come from the file system
 * this program walks, not from an archive. */
int copy_tree(const char *src)
{
    struct archive *disk = archive_read_disk_new();
    struct archive *ext = archive_write_disk_new();
    struct archive_entry *entry;
    archive_read_disk_open(disk, src);
    while (archive_read_next_header(disk, &entry) == ARCHIVE_OK) {
        archive_read_disk_descend(disk);
        if (archive_write_header(ext, entry) != ARCHIVE_OK)
            break;
    }
    archive_write_free(ext);
    archive_read_free(disk);
    return 0;
}
