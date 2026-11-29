import pandas as pd
from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def report():
    region = request.args.get("region")
    frame = pd.read_sql("SELECT * FROM sales WHERE region = %s", app.config["DB"], params=(region,))
    app.config["REPORT"] = frame
    return "ok"
