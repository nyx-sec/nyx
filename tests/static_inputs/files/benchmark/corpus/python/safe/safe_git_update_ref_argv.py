import subprocess


def update_ref(ref, new_value):
    """Point a ref at a commit. The argv list runs git without a shell."""
    subprocess.check_call(["git", "update-ref", ref, new_value])


def delete_ref(ref):
    subprocess.check_call(["git", "update-ref", "-d", ref])


def reset_main():
    # The only caller passes fixed refs.
    update_ref("refs/heads/main", "refs/remotes/origin/main")
    delete_ref("refs/heads/old")
