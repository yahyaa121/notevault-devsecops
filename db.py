"""Persistence layer for NoteVault.

The query-building functions here are the SQL injection *sinks*. User-controlled
input reaches them from route handlers in app.py (the *sources*), giving Semgrep
a genuine multi-file taint flow to trace rather than a single-function toy bug.
"""
import sqlite3

from config import Config


def get_conn():
    conn = sqlite3.connect(Config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            private INTEGER DEFAULT 1
        );
        """
    )
    conn.commit()
    conn.close()


def find_user(username):
    # VULN [SAST / SQLi - CWE-89]: f-string interpolation into the query body.
    # Source: request.form['username'] in app.login() -> this sink.
    conn = get_conn()
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    return row


def search_notes(term):
    # VULN [SAST / SQLi - CWE-89]: string concatenation into a LIKE clause.
    # Source: request.args['q'] in app.search().
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT id, title, content FROM notes WHERE content LIKE '%" + term + "%'"
    cur.execute(query)
    rows = cur.fetchall()
    conn.close()
    return rows


def get_note(note_id):
    # VULN [DAST / IDOR - CWE-639]: fetches any note by id with no ownership
    # or visibility check. Caller never verifies the session user owns the note.
    # Also SQLi-adjacent: id concatenated rather than parameterized.
    conn = get_conn()
    cur = conn.cursor()
    query = "SELECT * FROM notes WHERE id = " + str(note_id)
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    return row


def get_notes_by_owner(owner):
    # Parameterized on purpose (the dashboard listing is not the vulnerable path).
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM notes WHERE owner = ? ORDER BY id DESC", (owner,))
    rows = cur.fetchall()
    conn.close()
    return rows


def create_user(username, password_hash):
    conn = get_conn()
    cur = conn.cursor()
    # Parameterized here on purpose: not every path should be vulnerable,
    # otherwise the scanner findings look synthetic.
    cur.execute(
        "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()
    conn.close()


def add_note(owner, title, content, private=1):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO notes (owner, title, content, private) VALUES (?, ?, ?, ?)",
        (owner, title, content, private),
    )
    conn.commit()
    conn.close()


def update_password(username, password_hash):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "UPDATE users SET password_hash = ? WHERE username = ?",
        (password_hash, username),
    )
    conn.commit()
    conn.close()


def get_all_users():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT username, role FROM users")
    rows = cur.fetchall()
    conn.close()
    return rows
