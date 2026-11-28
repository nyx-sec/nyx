import os

# CGI script: the whole environment is bound to a name first, then the
# request's extra path is read through it.
environ = os.environ


def main():
    name = environ.get("PATH_INFO", "")
    with open("/srv/files" + name) as f:
        print("Content-Type: text/plain\n")
        print(f.read())


main()
