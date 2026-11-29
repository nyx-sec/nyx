import os
import subprocess


def read_pipe_full(c):
    p = subprocess.Popen(c, stdout=subprocess.PIPE)
    out, _ = p.communicate()
    return p.returncode, out


def read_pipe(c):
    retcode, out = read_pipe_full(c)
    return out.decode()


def system(cmd):
    return subprocess.call(cmd)


class Submit:
    def edit_template(self, template_file):
        if "P4EDITOR" in os.environ and (os.environ.get("P4EDITOR") != ""):
            editor = os.environ.get("P4EDITOR")
        else:
            editor = read_pipe(["git", "var", "GIT_EDITOR"]).strip()
        system(["sh", "-c", ('%s "$@"' % editor), editor, template_file])

    def edit_env_only(self, template_file):
        editor = os.environ.get("P4EDITOR")
        system(["sh", "-c", ('%s "$@"' % editor), editor, template_file])
