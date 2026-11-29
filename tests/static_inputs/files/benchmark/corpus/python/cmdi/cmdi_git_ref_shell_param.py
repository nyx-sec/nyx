import subprocess


def update_ref(ref, new_value):
    """Point a ref at a commit through a shell command line: a ref name
    such as `main; rm -rf ~` runs a second command."""
    subprocess.check_call("git update-ref %s %s" % (ref, new_value), shell=True)
