import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    tool = request.args.get("tool")
    os.execvp(tool, [tool, "--version"])
