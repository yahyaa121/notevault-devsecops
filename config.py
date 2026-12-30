"""Application configuration.

NOTE: This is a deliberately vulnerable training app. Do NOT deploy.
"""
import os


class Config:
    # VULN [SAST / Secrets]: hardcoded application secret committed to source.
    # Semgrep rules: generic.secrets, python.flask.security.hardcoded-secret
    SECRET_KEY = "demo-lab-key-not-for-production"

    # VULN [SAST / Secrets]: hardcoded database credential.
    DB_PASSWORD = "demo-lab-password"

    DB_PATH = os.path.join(os.path.dirname(__file__), "notevault.db")
    UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")

    # VULN [SAST + DAST]: debug mode enabled -> Werkzeug interactive console,
    # stack-trace disclosure, arbitrary code execution via the debugger PIN bypass.
    DEBUG = True

    # JWT lifetime in seconds.
    TOKEN_TTL = 3600
