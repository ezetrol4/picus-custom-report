"""Dosya yolları ve .env."""
import json
import os
import sys

if getattr(sys, "frozen", False):          # PyInstaller: dosyalar exe'nin yanında
    HERE = os.path.dirname(sys.executable)
else:
    HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SETTINGS = os.path.join(HERE, "picus_ayarlar.json")
SIG_CACHE = os.path.join(HERE, "picus_imza_onbellek.json")
ERROR_LOG = os.path.join(HERE, "picus_hata_kaydi.json")


def load_env(path=os.path.join(HERE, ".env")):
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            key, eq, value = line.strip().partition("=")
            if eq and not key.startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def env(name):
    return (os.getenv(name) or "").strip()


def clean_token(token):
    token = (token or "").strip()
    return token[7:].strip() if token.lower().startswith("bearer ") else token


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_json(path, data):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
    except OSError:
        pass
