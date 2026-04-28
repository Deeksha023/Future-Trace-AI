from functools import wraps

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

from utils.analyzer import analyze_content


app = Flask(__name__)
# Secret key is required for Flask session support.
app.secret_key = "future-trace-ai-secret-key"

VALID_USERNAME = "admin"
VALID_PASSWORD = "1234"


def login_required(view_function):
    """Protect routes so only logged-in users can access them."""
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view_function(*args, **kwargs)

    return wrapped_view


@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""

    # If the user is already logged in, send them straight to the dashboard.
    if request.method == "GET" and "user" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if username == VALID_USERNAME and password == VALID_PASSWORD:
            session["user"] = username
            return redirect(url_for("index"))

        error = "Invalid username or password. Try admin / 1234."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    # Remove the session entry and return the user to the login page.
    session.clear()
    return redirect(url_for("login"))


@app.route("/analyze", methods=["POST"])
def analyze():
    # Keep the API protected as well so logged-out users cannot analyze data.
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    text = request.form.get("text", "").strip()
    image = request.files.get("image")

    analysis = analyze_content(text=text, image=image)
    return jsonify(analysis)


if __name__ == "__main__":
    app.run(debug=True)
