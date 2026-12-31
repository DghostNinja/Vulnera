import random
import sqlite3
import subprocess

import jwt
import requests
from flask import Flask, request, render_template_string
from flask_login import login_required

app = Flask(__name__)
db = sqlite3.connect("app.db")


@app.route("/search")
@login_required
def search():
    q = request.args.get("q")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")
    return str(cursor.fetchall())


@app.route("/profile")
@login_required
def profile():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/fetch")
@login_required
def fetch():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text


@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/download")
@login_required
def download():
    name = request.args.get("file")
    return open(name).read()


@app.route("/api/orders/<int:order_id>")
@login_required
def get_order(order_id):
    return db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()


@app.route("/register", methods=["POST"])
@login_required
def register():
    user = User(**request.json)
    return str(user)


@app.route("/pay", methods=["POST"])
@login_required
def pay():
    amount = request.json.get("amount")
    return charge(amount)


def decode_token(token):
    return jwt.decode(token, options={"verify_signature": False})


def withdraw(user_id, amount):
    balance = get_balance(user_id)
    if balance >= amount:
        balance = balance - amount
        save_balance(user_id, balance)


def reset_code():
    token = str(random.randint(100000, 999999))
    return token
