import os
import subprocess

import requests
from flask import request


def bad_sql(cur):
    name = request.args.get("name")
    # ruleid: vibesecure.py.sql-injection
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")


def ok_sql(cur):
    name = request.args.get("name")
    # ok: vibesecure.py.sql-injection
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))


def bad_cmd():
    host = request.args.get("host")
    # ruleid: vibesecure.py.command-injection
    os.system("ping " + host)


def bad_cmd_shell():
    host = request.form.get("host")
    # ruleid: vibesecure.py.command-injection
    subprocess.run("ping " + host, shell=True)


def ok_cmd():
    host = request.args.get("host")
    # ok: vibesecure.py.command-injection
    subprocess.run(["ping", host])


def bad_ssrf():
    url = request.args.get("url")
    # ruleid: vibesecure.py.ssrf
    return requests.get(url).text


def ok_ssrf():
    # ok: vibesecure.py.ssrf
    return requests.get("https://api.example.com/health").text
