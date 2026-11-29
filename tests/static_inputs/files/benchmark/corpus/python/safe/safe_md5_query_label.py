import hashlib


def count_unique(documents):
    # MD5 only drops duplicate documents from a batch.
    seen = set()
    for text in documents:
        h = hashlib.md5(text.encode("utf-8")).hexdigest()
        if h in seen:
            continue
        seen.add(h)
    return len(seen)
