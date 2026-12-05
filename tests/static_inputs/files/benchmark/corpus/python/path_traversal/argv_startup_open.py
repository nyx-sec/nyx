import os
import sys


def run_startup():
    # Twin of safe/safe_environ_startup_open.py with the path taken from the
    # command line instead of the environment.
    startup = sys.argv[1]
    if startup and os.path.isfile(startup):
        with open(startup) as f:
            return f.read()
    return ""
