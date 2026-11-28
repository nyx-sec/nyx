import json
from flask import Flask, request

app = Flask(__name__)


@app.route("/restore", methods=["POST"])
def restore():
    blob = request.get_data()
    state = json.loads(blob)
    app.config["STATE"] = state
    return "ok"
