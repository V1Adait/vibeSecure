import os

from flask import request


def ping():
    os.system("ping " + request.args.get("host"))  # nosem
