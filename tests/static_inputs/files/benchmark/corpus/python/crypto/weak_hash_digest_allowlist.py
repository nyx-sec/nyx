import hashlib

TRUSTED_PLUGINS = {"5d41402abc4b2a76b9719d911017c592"}


def load_plugin(blob):
    # The MD5 of the plugin decides whether it is trusted.
    if hashlib.md5(blob).hexdigest() not in TRUSTED_PLUGINS:
        raise ValueError("untrusted plugin")
    return len(blob)
