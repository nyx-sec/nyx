import os


def run_startup():
    # PYTHONSTARTUP is set by the user who launched the shell.
    startup = os.environ.get("PYTHONSTARTUP")
    if startup and os.path.isfile(startup):
        with open(startup) as f:
            return f.read()
    return ""
