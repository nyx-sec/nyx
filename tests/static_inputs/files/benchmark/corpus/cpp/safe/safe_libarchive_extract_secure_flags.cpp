#include <archive.h>
#include <archive_entry.h>

class Extractor {
public:
    bool extractAll(struct archive *reader);
    bool cancelled() const;
private:
    int extractionFlags() const;
};

int Extractor::extractionFlags() const
{
    return ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS
        | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
}

bool Extractor::extractAll(struct archive *reader)
{
    struct archive *writer = archive_write_disk_new();
    struct archive_entry *entry;
    while (!cancelled() && (archive_read_next_header(reader, &entry) == ARCHIVE_OK)) {
        int flags = extractionFlags();
        if (archive_entry_sparse_count(entry) > 0) {
            flags |= ARCHIVE_EXTRACT_SPARSE;
        }
        archive_write_disk_set_options(writer, flags);
        if (archive_write_header(writer, entry) != ARCHIVE_OK) {
            break;
        }
    }
    archive_write_free(writer);
    return true;
}
