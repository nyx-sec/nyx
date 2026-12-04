import os


def run_tool():
    tool = os.environ["APP_TOOL"]
    os.system(tool)
