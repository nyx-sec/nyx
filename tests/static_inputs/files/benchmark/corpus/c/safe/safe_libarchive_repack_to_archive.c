#include <archive.h>
#include <archive_entry.h>

/* Copies every entry into another archive: archive_write_header on an
 * archive writer encodes the entry and creates no file. */
int repack(struct archive *in, const char *out_path)
{
    struct archive *out = archive_write_new();
    struct archive_entry *entry;
    archive_write_set_format_pax_restricted(out);
    archive_write_open_filename(out, out_path);
    while (archive_read_next_header(in, &entry) == ARCHIVE_OK) {
        if (archive_write_header(out, entry) != ARCHIVE_OK)
            break;
    }
    archive_write_free(out);
    return 0;
}
