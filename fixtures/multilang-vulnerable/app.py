import os
import pickle

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user(cur=None):
    name = request.args.get("name")
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return "ok"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping " + host)
    return "ok"


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


def run_generated(client):
    resp = client.chat.completions.create(model="m", messages=[])
    exec(resp.choices[0].message.content)
