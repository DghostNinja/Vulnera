import os
import re
import sqlite3
import subprocess
from flask import Flask, request, send_file
import requests

app = Flask(__name__)
ALLOWED_HOSTS = {"localhost": "127.0.0.1", "internal": "10.0.0.5"}
ALLOWED_FILES = {"readme.txt", "guide.txt"}

@app.route("/user")
def get_user():
    uid = request.args.get("id", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return str(cur.fetchall())

@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    if host not in ALLOWED_HOSTS:
        return "invalid host", 400
    target = ALLOWED_HOSTS[host]
    out = subprocess.run(["ping", "-c", "1", target], capture_output=True, text=True, shell=False)
    return out.stdout

@app.route("/download")
def download():
    name = os.path.basename(request.args.get("name", "readme.txt"))
    if name not in ALLOWED_FILES:
        return "not found", 404
    return send_file(os.path.join("/srv/files", name))

@app.route("/fetch")
def fetch():
    alias = request.args.get("target", "localhost")
    if alias not in ALLOWED_HOSTS:
        return "invalid target", 400
    url = "https://" + ALLOWED_HOSTS[alias]
    return requests.get(url, timeout=5).text[:1000]
