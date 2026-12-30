"""Application logging.

This module is the A09 (Security Logging & Alerting Failures) demonstration.
Two distinct failures live here:
  1. When it DOES log, it writes sensitive data (plaintext passwords) to the file.
  2. It only records successful logins. Failed logins, injection attempts, IDOR
     access, password resets, SSRF, and admin actions are never logged, and there
     is no alerting on anomalies -- so an attack leaves no trace.
"""
import logging

# Dedicated logger so only our security events land in app.log (no server noise).
_log = logging.getLogger("notevault")
_log.setLevel(logging.INFO)
_log.propagate = False
if not _log.handlers:
    _h = logging.FileHandler("app.log")
    _h.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    _log.addHandler(_h)


def log_login(username, password, success):
    # VULN [A09 - CWE-532]: logs the cleartext password on success...
    if success:
        _log.info(f"login_ok user={username} password={password}")
    # ...and silently drops every failed attempt. Brute force is invisible,
    # and nothing here ever raises an alert. (Intentional: no else branch.)


def read_log(lines=40):
    try:
        with open("app.log") as f:
            return "".join(f.readlines()[-lines:]) or "(log is empty)"
    except FileNotFoundError:
        return "(no log yet)"
