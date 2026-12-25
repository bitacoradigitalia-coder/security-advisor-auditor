from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/resource/<resource_id>")
@login_required
def endpoint(resource_id):
    return Record.query.get(resource_id)
