# NoteVault — DevSecOps Application Security Lab

A realistic internal team notes app — login, notes, search, file attachments,
settings, team directory. It is **intentionally insecure**: every vulnerability
is disguised as an ordinary product feature, with no hints in the UI or page
source. Use it to validate a DevSecOps toolchain — Semgrep (SAST) on the source,
OWASP ZAP (DAST) on the running app. Flaws span `app.py → db.py / auth.py /
utils.py / logger.py`, giving static analysis real multi-file taint flows.

> ⚠️ Never deploy. Run only on an isolated host you control.

## Security pipeline and recorded results

The Azure Pipelines configuration illustrates separate build, Semgrep static analysis, and OWASP ZAP dynamic analysis stages, with threshold-based quality gates and report artifacts. It targets a deliberately vulnerable Flask application and is designed only for controlled lab execution.

| Analysis | Recorded result |
|---|---|
| Semgrep SAST | 3 error-level findings |
| OWASP ZAP DAST | 12 alert types: 3 medium, 6 low, 3 informational |

These counts are from existing local scan reports; they are not a fresh scan and do not establish that the application is secure. The public repository excludes raw reports, institutional documents, uploads, and local databases. The example secrets are synthetic; the app binds to loopback by default.

## Run

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python seed.py
python app.py            # http://127.0.0.1:5000
```

Seeded accounts: `alice / password1`, `bob / hunter2`, `admin / Admin@123`.

## Where each OWASP Top 10:2025 vulnerability hides

The left column is what the user sees; the right is the flaw underneath.

| Feature in the UI | OWASP 2025 | Vulnerability | Exploit (logged in as alice) |
|---|---|---|---|
| Open any note | **A01** | IDOR | URL `/note/2` reads bob's private note — no ownership check |
| Session cookie | **A01** | Broken JWT verify | Signature not checked; forge a cookie with `role: admin` |
| Settings → Link preview | **A01** | SSRF | Preview `http://127.0.0.1:5000/team?clearance=x` or `http://169.254.169.254/` — server makes the request |
| (server config) | **A02** | Misconfiguration | debug on; missing CSP/XFO/HSTS; `Server` header leaks version |
| requirements.txt | **A03** | Supply chain | PyYAML/Werkzeug/PyJWT pinned to CVE-bearing versions |
| Password storage | **A04** | Weak crypto | Unsalted MD5 (`auth.hash_password`) |
| Search box | **A05** | SQL injection | `' UNION SELECT id,username,password_hash FROM users -- ` dumps hashes |
| Search box | **A05** | Reflected XSS | Search `<script>alert(1)</script>` |
| New note | **A05** | Stored XSS | Save a note containing `<script>alert(1)</script>`, then open it ("rich text") |
| Settings → Diagnostics | **A05** | Command injection | Host `127.0.0.1;id` runs `id` |
| Files → View | **A05** | Path traversal | View file `../config.py` leaks secrets |
| Forgot password | **A06** | Insecure design | Reset code = `md5("reset-"+user)[:8]`; compute admin's offline → reset admin's password |
| Sign-in form | **A07** | Auth failures | No rate limit; distinct "no account" vs "wrong password" enables enumeration |
| Settings → Backup & restore | **A08** | Insecure deserialization | Paste `!!python/object/apply:os.system ["id"]` |
| Team → Activity log | **A09** | Logging failures | Log stores plaintext passwords; failed logins / attacks never recorded; no alerts |
| Team → Directory filter | **A10** | Fail-open | Clearance filter `abc` throws → exposes all members instead of denying |

## Route → sink reference (for Semgrep mapping)

- `/login`, `/search` → `db.find_user`, `db.search_notes` (SQLi)
- `/note/<id>` → `db.get_note` (IDOR) + `note.html` `|safe` (stored XSS)
- `/search` → `search.html` `|safe` (reflected XSS)
- `/files/view` → `utils.read_upload` (path traversal)
- `/settings/diagnostics` → `utils.ping_host` (command injection)
- `/settings/preview` → `utils.fetch_url` (SSRF)
- `/settings/restore` → `utils.parse_yaml_config` (deserialization)
- `/forgot`,`/reset` → `auth.reset_token` (predictable token)
- `/team` → fail-open `int()` guard (A10) + `logger.read_log` (A09)
- `auth.verify_token` → `verify_signature: False` (broken JWT)

## Two nuances worth putting in the report

**SQLi:** the login field (`db.find_user`) is injectable and Semgrep flags it,
but it does **not** give a one-shot auth bypass — the password is checked
separately in Python against the returned hash, not inside the SQL query. The
working exploit is the **search** endpoint (UNION dump). A SAST "SQLi here"
finding and a working DAST exploit don't always sit on the same endpoint.

**A09 and A10 are the categories scanners underserve:** missing log coverage and
fail-open error handling are largely invisible to automated SAST/DAST. They're
here so you can argue, in the comparative analysis, where tooling stops and
manual review begins.

## SAST / DAST split (comparative analysis)

- **SAST-only:** deserialization, weak hash, broken JWT verify, predictable reset
  token, secrets-in-logs — code/logic flaws dynamic traffic may not trigger.
- **DAST-only:** missing headers, debug server, no rate limiting, version leak,
  fail-open gate — runtime/config issues invisible in source.
- **Overlap:** SQLi, XSS, command injection, path traversal, SSRF — Semgrep
  proves the flaw at a line; ZAP proves it's reachable over HTTP.

## Scan commands

```bash
semgrep --config p/python --config p/flask --config p/security-audit .
# DAST: point ZAP at http://127.0.0.1:5000 ; log in so the spider crawls
# authenticated pages, then run an active scan.
```

## License

The original project code is licensed under the [MIT License](LICENSE). Third-party materials retain their respective licenses and rights.
