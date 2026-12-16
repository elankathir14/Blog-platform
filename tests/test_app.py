import re
import sqlite3

import pytest

from app import create_app


@pytest.fixture()
def app(tmp_path):
    db_path = tmp_path / "test_blog.db"
    application = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_path),
            "SECRET_KEY": "test-secret-key",
        }
    )
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()


def extract_csrf_token(html_bytes):
    html = html_bytes.decode("utf-8")
    match = re.search(
        r'name="csrf_token"\s+value="([0-9a-f]+)"', html
    )
    assert match is not None, "Expected csrf_token hidden input in HTML form"
    return match.group(1)


def register_user(client, username, email, password, confirm_password=None):
    page = client.get("/register")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": confirm_password
            if confirm_password is not None
            else password,
        },
        follow_redirects=False,
    )


def login_user(client, identifier, password, next_url=""):
    url = f"/login?next={next_url}" if next_url else "/login"
    page = client.get(url)
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "identifier": identifier,
            "password": password,
            "next": next_url,
        },
        follow_redirects=False,
    )


def create_post(client, title, content):
    page = client.get("/create")
    assert page.status_code == 200
    token = extract_csrf_token(page.data)
    return client.post(
        "/create",
        data={"csrf_token": token, "title": title, "content": content},
        follow_redirects=False,
    )


def test_database_auto_initializes_tables_and_foreign_keys(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"users", "posts", "comments"}.issubset(tables)

        post_fks = conn.execute("PRAGMA foreign_key_list(posts)").fetchall()
        comment_fks = conn.execute(
            "PRAGMA foreign_key_list(comments)"
        ).fetchall()
        assert any(fk[2] == "users" for fk in post_fks)
        assert {fk[2] for fk in comment_fks} == {"posts", "users"}
    finally:
        conn.close()


def test_registration_validation_and_password_hashing(app, client):
    # Invalid inputs rejected
    bad_resp = register_user(client, "ab", "bad-email", "123", "456")
    assert bad_resp.status_code == 400
    assert b"Username must be 3 to 30 characters" in bad_resp.data
    assert b"Please enter a valid email address." in bad_resp.data
    assert b"Password must be between 6 and 128 characters." in bad_resp.data
    assert b"Passwords do not match." in bad_resp.data

    # Valid registration
    resp = register_user(client, "alice", "Alice@Example.com", "secret123")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/login")

    # Verify password is hashed in SQLite and email stored lowercased
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", ("alice",)
        ).fetchone()
        assert user is not None
        assert user["email"] == "alice@example.com"
        assert user["password_hash"] != "secret123"
        assert ":" in user["password_hash"]
    finally:
        conn.close()

    # Duplicate username or email (case-insensitive) rejected
    dup_user = register_user(client, "ALICE", "other@example.com", "secret123")
    assert dup_user.status_code == 400
    assert b"That username is already taken." in dup_user.data

    dup_email = register_user(client, "alice2", "alice@example.com", "secret123")
    assert dup_email.status_code == 400
    assert b"An account with that email already exists." in dup_email.data


def test_login_logout_and_open_redirect_protection(client):
    register_user(client, "bob", "bob@example.com", "pass1234")

    # Wrong password rejected
    bad_login = login_user(client, "bob", "wrongpass")
    assert bad_login.status_code == 401
    assert b"Invalid username/email or password." in bad_login.data

    # Login via email with unsafe external next URL falls back to /
    ok_login = login_user(
        client, "bob@example.com", "pass1234", next_url="https://evil.example"
    )
    assert ok_login.status_code == 302
    assert ok_login.headers["Location"].endswith("/")

    home = client.get("/")
    assert b"bob" in home.data
    assert b"Logout" in home.data

    # Logout via POST with CSRF
    token = extract_csrf_token(home.data)
    logout_resp = client.post(
        "/logout", data={"csrf_token": token}, follow_redirects=True
    )
    assert logout_resp.status_code == 200
    assert b"You have been logged out." in logout_resp.data
    assert b"Login" in logout_resp.data


def test_csrf_protection_blocks_missing_or_invalid_tokens(client):
    register_user(client, "carol", "carol@example.com", "pass1234")

    # Missing CSRF token on login
    resp_no_csrf = client.post(
        "/login", data={"identifier": "carol", "password": "pass1234"}
    )
    assert resp_no_csrf.status_code == 403

    # Valid login, then missing CSRF on create
    login_user(client, "carol", "pass1234")
    resp_create = client.post(
        "/create", data={"title": "No CSRF", "content": "Should fail"}
    )
    assert resp_create.status_code == 403

    # Wrong CSRF token
    resp_bad_csrf = client.post(
        "/create",
        data={
            "csrf_token": "0000deadbeef",
            "title": "Bad CSRF",
            "content": "Should fail",
        },
    )
    assert resp_bad_csrf.status_code == 403


def test_post_crud_search_and_authorization(app, client):
    # Unauthenticated /create redirects to login
    unauth = client.get("/create", follow_redirects=False)
    assert unauth.status_code == 302
    assert "/login" in unauth.headers["Location"]

    # Register & login User A (alice)
    register_user(client, "alice", "alice@example.com", "pass1234")
    login_user(client, "alice", "pass1234")

    # Empty post fails validation
    page = client.get("/create")
    token = extract_csrf_token(page.data)
    bad_post = client.post(
        "/create", data={"csrf_token": token, "title": "   ", "content": ""}
    )
    assert bad_post.status_code == 400
    assert b"Post title is required." in bad_post.data
    assert b"Post content is required." in bad_post.data

    # Create valid post
    created = create_post(
        client, "Flask 100% Guide", "Learn Flask with SQLite and sessions."
    )
    assert created.status_code == 302
    post_url = created.headers["Location"]
    assert "/post/" in post_url

    # Home and detail pages display post
    home = client.get("/")
    assert b"Flask 100% Guide" in home.data

    # Search works (including literal % sign!)
    search_hit = client.get("/?q=100%25")
    assert search_hit.status_code == 200
    assert b"Flask 100% Guide" in search_hit.data

    search_miss = client.get("/?q=nonexistent_topic")
    assert search_miss.status_code == 200
    assert b"No posts found" in search_miss.data

    # Alice edits own post
    edit_page = client.get(f"{post_url}/edit")
    assert edit_page.status_code == 200
    edit_token = extract_csrf_token(edit_page.data)
    edited = client.post(
        f"{post_url}/edit",
        data={
            "csrf_token": edit_token,
            "title": "Flask Updated Guide",
            "content": "Updated body content.",
        },
        follow_redirects=True,
    )
    assert edited.status_code == 200
    assert b"Flask Updated Guide" in edited.data
    assert b"Updated body content." in edited.data

    # Logout Alice, register & login Bob
    home_token = extract_csrf_token(client.get("/").data)
    client.post("/logout", data={"csrf_token": home_token})
    register_user(client, "bob", "bob@example.com", "pass1234")
    login_user(client, "bob", "pass1234")

    # Bob cannot edit or delete Alice's post
    assert client.get(f"{post_url}/edit").status_code == 403
    bob_detail = client.get(post_url)
    assert bob_detail.status_code == 200
    assert b"Edit" not in bob_detail.data or b"/edit" not in bob_detail.data
    bob_token = extract_csrf_token(bob_detail.data)

    forbidden_edit = client.post(
        f"{post_url}/edit",
        data={
            "csrf_token": bob_token,
            "title": "Hacked",
            "content": "Hacked content",
        },
    )
    assert forbidden_edit.status_code == 403

    forbidden_delete = client.post(
        f"{post_url}/delete", data={"csrf_token": bob_token}
    )
    assert forbidden_delete.status_code == 403

    # Switch back to Alice and delete her post
    client.post("/logout", data={"csrf_token": bob_token})
    login_user(client, "alice", "pass1234")
    alice_detail = client.get(post_url)
    alice_token = extract_csrf_token(alice_detail.data)
    deleted = client.post(
        f"{post_url}/delete",
        data={"csrf_token": alice_token},
        follow_redirects=True,
    )
    assert deleted.status_code == 200
    assert b"Post deleted successfully." in deleted.data
    assert client.get(post_url).status_code == 404


def test_comments_create_display_delete_cascade_and_xss_escaping(app, client):
    # Alice creates a post
    register_user(client, "alice", "alice@example.com", "pass1234")
    login_user(client, "alice", "pass1234")
    created = create_post(
        client,
        "Post <script>alert(1)</script>",
        "Body with <b>HTML</b> content.",
    )
    post_url = created.headers["Location"]
    post_id = int(post_url.rsplit("/", 1)[-1])

    # Logout Alice, register & login Bob
    logout_tok = extract_csrf_token(client.get("/").data)
    client.post("/logout", data={"csrf_token": logout_tok})

    # Unauthenticated viewer sees login prompt instead of comment box
    anon_detail = client.get(post_url)
    assert anon_detail.status_code == 200
    assert b"Want to join the conversation?" in anon_detail.data
    assert b"<script>alert(1)</script>" not in anon_detail.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in anon_detail.data

    register_user(client, "bob", "bob@example.com", "pass1234")
    login_user(client, "bob", "pass1234")

    detail = client.get(post_url)
    bob_token = extract_csrf_token(detail.data)

    # Empty comment rejected
    empty_comment = client.post(
        f"{post_url}/comment",
        data={"csrf_token": bob_token, "content": "   "},
        follow_redirects=True,
    )
    assert b"Comment cannot be empty." in empty_comment.data

    # Valid comment added (with XSS payload escaped)
    add_resp = client.post(
        f"{post_url}/comment",
        data={
            "csrf_token": bob_token,
            "content": "Great article! <img src=x onerror=alert(1)>",
        },
        follow_redirects=True,
    )
    assert add_resp.status_code == 200
    assert b"Comment added!" in add_resp.data
    assert b"Comments (1)" in add_resp.data
    assert b"&lt;img src=x onerror=alert(1)&gt;" in add_resp.data

    # Fetch comment ID from DB
    conn = sqlite3.connect(app.config["DATABASE"])
    comment_row = conn.execute(
        "SELECT id FROM comments WHERE post_id = ?", (post_id,)
    ).fetchone()
    conn.close()
    assert comment_row is not None
    comment_id = comment_row[0]

    # Alice logs in and tries to delete Bob's comment -> 403 Forbidden
    client.post("/logout", data={"csrf_token": extract_csrf_token(add_resp.data)})
    login_user(client, "alice", "pass1234")
    alice_detail = client.get(post_url)
    alice_token = extract_csrf_token(alice_detail.data)
    forbidden_del = client.post(
        f"/comment/{comment_id}/delete", data={"csrf_token": alice_token}
    )
    assert forbidden_del.status_code == 403

    # Bob logs back in and deletes his own comment
    client.post("/logout", data={"csrf_token": alice_token})
    login_user(client, "bob", "pass1234")
    bob_detail = client.get(post_url)
    bob_token = extract_csrf_token(bob_detail.data)
    del_resp = client.post(
        f"/comment/{comment_id}/delete",
        data={"csrf_token": bob_token},
        follow_redirects=True,
    )
    assert del_resp.status_code == 200
    assert b"Comment deleted." in del_resp.data
    assert b"Comments (0)" in del_resp.data

    # Add another comment then verify post deletion cascades to comments
    client.post(
        f"{post_url}/comment",
        data={"csrf_token": bob_token, "content": "Comment before cascade"},
    )
    client.post("/logout", data={"csrf_token": bob_token})
    login_user(client, "alice", "pass1234")
    alice_token = extract_csrf_token(client.get(post_url).data)
    client.post(f"{post_url}/delete", data={"csrf_token": alice_token})

    conn = sqlite3.connect(app.config["DATABASE"])
    remaining_comments = conn.execute(
        "SELECT COUNT(*) FROM comments WHERE post_id = ?", (post_id,)
    ).fetchone()[0]
    conn.close()
    assert remaining_comments == 0
