"""Populate the database with users and notes for testing.

Run once before scanning:  python seed.py
"""
import auth
import db


def main():
    db.init_db()

    db.create_user("admin", auth.hash_password("Admin@123"))
    db.create_user("alice", auth.hash_password("password1"))
    db.create_user("bob", auth.hash_password("hunter2"))

    db.add_note("alice", "Shopping", "milk, eggs, bread", private=1)
    db.add_note("bob", "Server creds", "root / toor on 10.0.0.5", private=1)

    # A pre-planted stored-XSS payload so /note/<id> demonstrates execution
    # without first POSTing through the API.
    db.add_note(
        "admin",
        "Welcome",
        "<script>document.title='xss'</script>Hello and welcome!",
        private=0,
    )

    print("Seeded users (admin/alice/bob) and 3 notes.")


if __name__ == "__main__":
    main()
