import os
import subprocess
from urllib.parse import parse_qs


def main():
    qs = parse_qs(os.environ.get("QUERY_STRING", ""))
    domain = qs.get("domain", [""])[0]
    print("Content-Type: text/plain\n")
    out = subprocess.check_output("whois " + domain, shell=True)
    print(out.decode())
