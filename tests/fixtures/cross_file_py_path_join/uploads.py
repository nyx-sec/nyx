import os

from werkzeug.utils import secure_filename

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), 'uploads')


def read_upload(name):
    safe = secure_filename(name)
    path = os.path.join(UPLOAD_DIR, safe)
    with open(path) as fh:
        return fh.read()
