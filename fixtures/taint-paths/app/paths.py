import html
import os


def clean_path(name: str) -> str:
    base = os.path.realpath("/srv/data")
    full = os.path.realpath(os.path.join(base, name))
    if not full.startswith(base):
        raise ValueError("outside the base directory")
    return full


def escape_html(text: str) -> str:
    return html.escape(text)


def check_name(name: str) -> None:
    if not name.isalnum():
        raise ValueError("bad name")
