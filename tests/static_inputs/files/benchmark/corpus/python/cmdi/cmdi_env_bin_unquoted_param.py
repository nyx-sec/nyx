import os
import shlex
import subprocess


def ping(host, count):
    host = shlex.quote(host)
    ping_bin = os.environ.get("PING_BIN", "ping")
    return subprocess.check_output(ping_bin + " -c " + count + " " + host, shell=True)
