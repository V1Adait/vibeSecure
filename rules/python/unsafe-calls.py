import hashlib
import pickle

import yaml


def bad_pickle(blob):
    # ruleid: vibesecure.py.unsafe-deserialisation
    return pickle.loads(blob)


def bad_yaml(text):
    # ruleid: vibesecure.py.unsafe-deserialisation
    return yaml.load(text)


def ok_yaml(text):
    # ok: vibesecure.py.unsafe-deserialisation
    return yaml.safe_load(text)


def bad_hash(data):
    # ruleid: vibesecure.py.weak-hash
    return hashlib.md5(data).hexdigest()


def ok_hash(data):
    # ok: vibesecure.py.weak-hash
    return hashlib.sha256(data).hexdigest()


# ruleid: vibesecure.py.hardcoded-secret-assignment
API_KEY = "sk-live-not-a-real-key-0123456789"

# ok: vibesecure.py.hardcoded-secret-assignment
API_KEY_ENV_NAME = ""

# ok: vibesecure.py.hardcoded-secret-assignment
page_title = "Settings"
