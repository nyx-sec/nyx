import os

BANNER_DIR = os.path.join(os.path.dirname(__file__), 'banners')


def read_banner(name):
    path = os.path.join(BANNER_DIR, name)
    with open(path) as fh:
        return fh.read()
