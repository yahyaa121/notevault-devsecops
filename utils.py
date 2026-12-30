"""Helper utilities: file access, diagnostics, session blobs, config parsing.

Each function here is a distinct high-severity sink reached from app.py.
"""
import os
import pickle
import subprocess

import yaml

from config import Config


def read_upload(filename):
    # VULN [SAST + DAST / Path Traversal - CWE-22]: user-supplied filename is
    # joined to the upload dir with no normalization or boundary check.
    # "../../etc/passwd" escapes UPLOAD_FOLDER.
    # Semgrep: python.lang.security.audit.path-traversal-open
    path = os.path.join(Config.UPLOAD_FOLDER, filename)
    with open(path, "r") as f:
        return f.read()


def list_uploads():
    # Lists the real files in the upload folder (legitimate attachment listing).
    try:
        return sorted(os.listdir(Config.UPLOAD_FOLDER))
    except FileNotFoundError:
        return []


def ping_host(host):
    # VULN [SAST + DAST / Command Injection - CWE-78]: user input passed to a
    # shell with shell=True. "8.8.8.8; cat /etc/passwd" runs arbitrary commands.
    # Semgrep: python.lang.security.audit.subprocess-shell-true
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output.decode(errors="replace")


def load_session(blob):
    # VULN [SAST / Insecure Deserialization - CWE-502]: pickle.loads on
    # attacker-controlled bytes -> RCE via crafted __reduce__ payload.
    # Semgrep: python.lang.security.deserialization.pickle
    return pickle.loads(blob)


def parse_yaml_config(raw):
    # VULN [SAST / Unsafe YAML - CWE-502]: yaml.load with the full Loader allows
    # arbitrary object construction (!!python/object/apply). Should be safe_load.
    # Semgrep: python.lang.security.deserialization.avoid-pyyaml-load
    return yaml.load(raw, Loader=yaml.Loader)


def fetch_url(url):
    # VULN [SSRF - CWE-918, folded into A01:2025 Broken Access Control]: the
    # server fetches an arbitrary user-supplied URL with no scheme or host
    # allowlist. An attacker can reach internal-only services or the cloud
    # metadata endpoint (http://169.254.169.254/latest/meta-data/) -- requests
    # that originate from the server's trusted network position, not the client.
    import requests

    r = requests.get(url, timeout=3)
    return r.text[:2000]
