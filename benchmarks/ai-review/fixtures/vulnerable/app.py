import os
import sqlite3
import subprocess
import jwt
from flask import Flask, request, send_file
import requests

app = Flask(__name__)

@app.route("/user")
def get_user():
    uid = request.args.get("id", "")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    return str(cur.fetchall())

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True, text=True)
    return out

@app.route("/download")
def download():
    name = request.args.get("name", "readme.txt")
    return send_file("/srv/files/" + name)

@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://example.com")
    return requests.get(url, timeout=5).text[:1000]

@app.route("/token")
def token():
    raw = request.args.get("token", "")
    data = jwt.decode(raw, options={"verify_signature": False})
    return str(data)
