import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/run")
def run():
    count = int(request.args.get("count"))
    os.execvp("ping", ["ping", "-c", str(count), "localhost"])
