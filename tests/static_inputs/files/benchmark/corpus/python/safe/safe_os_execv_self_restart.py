import os
import sys


def restart():
    # Re-run the tool with the same command line.
    os.execvp("python3", ["python3"] + sys.argv)


if __name__ == "__main__":
    restart()
