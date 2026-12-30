"""One demo user, signed-in session, every page protected."""
import os

from flask import flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

OPEN_ENDPOINTS = {"login", "static"}


def init_auth(app):
    @app.before_request
    def require_login():
        if request.endpoint not in OPEN_ENDPOINTS and "user" not in session:
            return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = os.environ.get("TRUSTRAIL_USER", "analyst")
            saved = os.environ.get("TRUSTRAIL_PASSWORD_HASH", "")
            if (saved and request.form.get("username") == user
                    and check_password_hash(saved, request.form.get("password", ""))):
                session.clear()
                session["user"] = user
                return redirect(url_for("dashboard"))
            flash("Wrong username or password.")
        return render_template("login.html")