from flask import Flask

app = Flask(__name__)


@app.route("/resource/<resource_id>")
def endpoint(resource_id):
    return Record.query.get(resource_id)
