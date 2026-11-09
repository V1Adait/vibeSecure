import widgetlib


def setup():
    widgetlib.configure("fast", retries=3)


def handle(text):
    widgetlib.send(text)


def fetch():
    return widgetlib.fetch("https://example.com")


def save(text):
    doc = widgetlib.Document(text)
    doc.save()
