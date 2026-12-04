import os

REPORT_DIR = os.path.join(os.path.dirname(__file__), 'reports')


def read_report(name):
    path = os.path.join(REPORT_DIR, name)
    with open(path) as fh:
        return fh.read()
