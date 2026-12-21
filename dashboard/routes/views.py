"""HTML rendering routes for the web interface."""

from flask import Blueprint, current_app, render_template

views_bp = Blueprint("views_bp", __name__)


@views_bp.get("/")
def index():
    return render_template("index.html")


@views_bp.get("/favicon.ico")
def favicon():
    # Browsers ask for /favicon.ico even when the page links an SVG icon.
    return current_app.send_static_file("favicon.svg")
