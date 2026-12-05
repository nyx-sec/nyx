import os


def run_agent():
    agent = os.environ["HTTP_USER_AGENT"]
    os.system(agent)
