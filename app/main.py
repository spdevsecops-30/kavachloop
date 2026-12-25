import json
import os
from datetime import datetime, timezone

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
os.makedirs("logs", exist_ok=True)

USERS = {"demo": generate_password_hash("demo12345")}   # lab-only account
PRODUCTS = ["laptop", "mouse", "keyboard", "monitor"]


@app.after_request
def log_request(response):
    event = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "client_ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "query": request.query_string.decode(errors="replace"),
        "status": response.status_code,
        "user_agent": request.headers.get("User-Agent", ""),
    }
    with open("logs/app.log", "a") as f:
        f.write(json.dumps(event) + "\n")
    return response


@app.get("/")
def home():
    return jsonify(app="KavachLoop shop")


@app.get("/search")
def search():
    q = request.args.get("q", "").lower()
    return jsonify(results=[p for p in PRODUCTS if q in p])


@app.post("/login")
def login():
    saved = USERS.get(request.form.get("username", ""))
    if saved and check_password_hash(saved, request.form.get("password", "")):
        return jsonify(message="welcome")
    return jsonify(message="invalid login"), 401


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
