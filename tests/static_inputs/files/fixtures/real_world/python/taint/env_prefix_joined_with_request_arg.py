import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    cmd = os.environ["PING_BIN"] + " -c 1 " + host
    os.system(cmd)
    return "ok"


@app.route("/run")
def run():
    cmd = os.getenv("TOOL_PREFIX") + " " + request.args.get("target")
    os.system(cmd)
    return "ok"


@app.route("/version")
def version():
    cmd = os.getenv("TOOL_PREFIX") + " --version"
    os.system(cmd)
    return "ok"
