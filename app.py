"""NoteVault — internal notes workspace.

(Deliberately vulnerable training target. Vulnerabilities are disguised as
ordinary product features and span app.py -> db.py / auth.py / utils.py /
logger.py. The full OWASP Top 10:2025 is represented. See README for the map.)
"""
from flask import (
    Flask,
    request,
    redirect,
    url_for,
    render_template,
    make_response,
)

import auth
import db
import logger
import utils
from config import Config

app = Flask(__name__)
app.config.from_object(Config)


def current_user():
    token = request.cookies.get("session_token", "")
    if token:
        claims = auth.verify_token(token)  # A01: broken JWT verification
        if claims:
            return claims.get("sub"), claims.get("role", "user")
    return None, None


@app.route("/")
def home():
    username, _ = current_user()
    return redirect(url_for("dashboard")) if username else redirect(url_for("login"))


# ----------------------------- Auth -----------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if not username or not password:
        return render_template("register.html", error="Username and password required.")
    db.create_user(username, auth.hash_password(password))  # A04: MD5
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user = db.find_user(username)  # A05: SQLi sink (taint from form)
    if user and auth.verify_password(password, user["password_hash"]):
        logger.log_login(username, password, True)  # A09: logs plaintext password
        token = auth.create_token(user["username"], user["role"])
        resp = make_response(redirect(url_for("dashboard")))
        resp.set_cookie("session_token", token)  # A02/A07: no cookie flags
        return resp
    # A09: failed attempt not logged. A07: no rate limit + user enumeration below.
    msg = ("No account found for user '" + username + "'.") if not user else "Incorrect password."
    return render_template("login.html", error=msg)


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("session_token")
    return resp


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "GET":
        return render_template("forgot.html")
    username = request.form.get("username", "")
    token = auth.reset_token(username)  # A06: predictable token
    link = url_for("reset", user=username, token=token)
    return render_template("forgot.html", link=link, username=username)


@app.route("/reset", methods=["GET", "POST"])
def reset():
    if request.method == "GET":
        return render_template("reset.html", user=request.args.get("user", ""),
                               token=request.args.get("token", ""))
    username = request.form.get("user", "")
    token = request.form.get("token", "")
    new_password = request.form.get("password", "")
    if token == auth.reset_token(username):  # A06: only a guessable token guards reset
        db.update_password(username, auth.hash_password(new_password))
        return render_template("reset.html", done=True, user=username)
    return render_template("reset.html", error="Invalid reset code.", user=username, token=token)


# ----------------------------- Notes -----------------------------
@app.route("/dashboard")
def dashboard():
    username, role = current_user()
    if not username:
        return redirect(url_for("login"))
    notes = db.get_notes_by_owner(username)
    return render_template("dashboard.html", username=username, role=role,
                           notes=notes, active="notes")


@app.route("/note/new", methods=["POST"])
def new_note():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    db.add_note(username, request.form.get("title", ""), request.form.get("content", ""))
    return redirect(url_for("dashboard"))


@app.route("/note/<int:note_id>")
def view_note(note_id):
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    note = db.get_note(note_id)  # A01: IDOR, no ownership check
    # A05: stored XSS -> note.html renders content with |safe ("rich text")
    return render_template("note.html", note=note, username=username, active="notes")


@app.route("/search")
def search():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    term = request.args.get("q", "")
    rows = db.search_notes(term)  # A05: SQLi sink
    # A05: reflected XSS -> search.html echoes term with |safe
    return render_template("search.html", term=term, rows=rows, username=username, active="notes")


# ----------------------------- Files -----------------------------
@app.route("/files")
def files():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    attachments = utils.list_uploads()
    return render_template("files.html", username=username, attachments=attachments, active="files")


@app.route("/files/view")
def files_view():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    name = request.args.get("name", "")
    try:
        content = utils.read_upload(name)  # A05: path traversal sink
    except FileNotFoundError:
        content = "File not found."
    attachments = utils.list_uploads()
    return render_template("files.html", username=username, attachments=attachments,
                           viewing=name, file_content=content, active="files")


# ----------------------------- Settings -----------------------------
@app.route("/settings")
def settings():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    return render_template("settings.html", username=username, active="settings")


@app.route("/settings/preview")
def settings_preview():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    url = request.args.get("url", "")
    preview = None
    if url:
        try:
            preview = utils.fetch_url(url)  # A01: SSRF sink
        except Exception as e:
            preview = "Could not fetch: " + str(e)
    return render_template("settings.html", username=username, preview=preview,
                           preview_url=url, active="settings")


@app.route("/settings/restore", methods=["POST"])
def settings_restore():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    raw = request.form.get("data", "")
    try:
        parsed = utils.parse_yaml_config(raw)  # A08: insecure deserialization sink
        result = "Restored: " + str(parsed)
    except Exception as e:
        result = "Restore error: " + str(e)
    return render_template("settings.html", username=username, restore_result=result, active="settings")


@app.route("/settings/diagnostics")
def settings_diagnostics():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    host = request.args.get("host", "127.0.0.1")
    output = utils.ping_host(host)  # A05: command injection sink
    return render_template("settings.html", username=username, diag_output=output,
                           diag_host=host, active="settings")


# ----------------------------- Team -----------------------------
@app.route("/team")
def team():
    username, _ = current_user()
    if not username:
        return redirect(url_for("login"))
    clearance = request.args.get("clearance", "1")
    try:
        threshold = int(clearance)
        members = db.get_all_users() if threshold >= 1 else []
    except Exception:
        # A10: fail-open. Non-numeric clearance throws -> the directory exposes
        # every member (and their roles) instead of denying the request.
        members = db.get_all_users()
    audit = logger.read_log()  # A09: log shows successful logins (with passwords),
                               # but no failed logins / attacks were ever recorded.
    return render_template("team.html", username=username, members=members,
                           clearance=clearance, audit=audit, active="team")


@app.after_request
def headers(resp):
    # A02: hardening headers intentionally absent + server version disclosure.
    resp.headers["Server"] = "NoteVault/1.0 (Werkzeug)"
    return resp


if __name__ == "__main__":
    db.init_db()
    app.run(host="127.0.0.1", port=5000, debug=Config.DEBUG)  # A02: debug on
