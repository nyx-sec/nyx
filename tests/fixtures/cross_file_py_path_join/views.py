from flask import Flask, request

from . import banners, reports

app = Flask(__name__)


@app.route('/report')
def report():
    return reports.read_report(request.args.get('name', 'summary.csv'))


@app.route('/banner')
def banner():
    return banners.read_banner('welcome.txt')
