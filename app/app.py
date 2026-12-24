# SPDX-FileCopyrightText: 2026 evgp <https://github.com/evgp>
# SPDX-License-Identifier: MIT
"""A deliberately tiny Flask app used as a target for the DevSecOps pipeline.

It is NOT meant to be a good web app. It exists so that every scanner in the
pipeline (CodeQL, Trivy, Syft, ZAP) has something real to look at.
"""
import os

import requests  # intentionally outdated, see requirements.txt
from flask import Flask, jsonify, request

app = Flask(__name__)

# Secrets come from the environment, never from source code.
# The default below is an obviously fake placeholder for local runs only.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-not-a-real-secret")


@app.get("/")
def index():
    return jsonify(service="devsecops-lab", message="hello from a deliberately vulnerable lab")


@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/version")
def version():
    # Exposes the (old) requests version so you can see what Trivy/Syft found.
    return jsonify(requests=requests.__version__)


@app.get("/greet")
def greet():
    # jsonify escapes output, so this is safe. Try changing it to return an
    # f-string HTML response and watch CodeQL flag reflected XSS on your PR.
    name = request.args.get("name", "world")
    return jsonify(greeting=f"hello, {name}")


if __name__ == "__main__":
    # Local dev only. In the container gunicorn serves the app.
    app.run(host="127.0.0.1", port=8080)
