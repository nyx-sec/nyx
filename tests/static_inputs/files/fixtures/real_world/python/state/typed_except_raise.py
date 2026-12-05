def load_typed(path):
    # except OSError does not take the ValueError: it leaves with f open.
    f = open(path)
    try:
        data = f.read()
        if not data:
            raise ValueError("empty " + path)
    except OSError:
        f.close()
        raise
    f.close()
    return data


def load_catch_all(path):
    # except Exception takes the ValueError and closes f.
    f = open(path)
    try:
        data = f.read()
        if not data:
            raise ValueError("empty " + path)
    except Exception:
        f.close()
        raise
    f.close()
    return data
