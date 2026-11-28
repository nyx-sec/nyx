import dill
from flask import Flask, request

app = Flask(__name__)


@app.route("/restore", methods=["POST"])
def restore():
    blob = request.get_data()
    state = dill.loads(blob)
    app.config["STATE"] = state
    return "ok"
