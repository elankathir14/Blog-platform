import hmac
import math
import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATABASE = os.path.join(BASE_DIR, "database.db")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

MAX_EMAIL_LEN = 120
MIN_PASSWORD_LEN = 6
MAX_PASSWORD_LEN = 128
MAX_POST_TITLE_LEN = 150
MAX_POST_CONTENT_LEN = 20000
MAX_COMMENT_LEN = 2000


def get_db(app_instance=None):
    """Return a per-request SQLite connection with foreign keys enabled."""
    if "db" not in g:
        db_path = (
            app_instance.config["DATABASE"]
            if app_instance is not None
            else current_db_path()
        )
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def current_db_path():
    """Resolve the active SQLite database path from Flask app context."""
    from flask import current_app

    return current_app.config["DATABASE"]


def close_db(exception=None):
    """Close the per-request SQLite connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path):
    """Initialize SQLite tables and indexes automatically if missing."""
    db_dir = os.path.dirname(os.path.abspath(db_path))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (post_id) REFERENCES posts (id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_posts_user_id ON posts (user_id);
            CREATE INDEX IF NOT EXISTS idx_posts_created_at ON posts (created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_comments_post_id ON comments (post_id);
            CREATE INDEX IF NOT EXISTS idx_comments_user_id ON comments (user_id);
            """
        )
        conn.commit()
    finally:
        conn.close()


def is_safe_redirect_url(target):
    """Verify a redirect target is a relative local path without scheme or host."""
    if not target:
        return False
    parsed = urlparse(target)
    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith("//")
    )


def format_timestamp(value):
    """Format a SQLite UTC timestamp into a clean human-readable string."""
    if not value:
        return ""
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return str(value)
    return dt.strftime("%b %d, %Y at %I:%M %p").replace(" 0", " ")


def build_excerpt(text, max_length=170):
    """Create a clean plain-text excerpt from post content."""
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_length:
        return collapsed
    trimmed = collapsed[:max_length].rsplit(" ", 1)[0].strip()
    return f"{trimmed}..." if trimmed else f"{collapsed[:max_length]}..."


def estimate_reading_time(text):
    """Estimate reading time in minutes based on word count."""
    word_count = len(text.split())
    return max(1, math.ceil(word_count / 200))


def validate_registration(username, email, password, confirm_password):
    """Validate registration form inputs and return a list of error messages."""
    errors = []
    if not USERNAME_RE.match(username):
        errors.append(
            "Username must be 3 to 30 characters and contain only letters, numbers, underscores, or hyphens."
        )
    if not email or len(email) > MAX_EMAIL_LEN or not EMAIL_RE.match(email):
        errors.append("Please enter a valid email address.")
    if len(password) < MIN_PASSWORD_LEN or len(password) > MAX_PASSWORD_LEN:
        errors.append(
            f"Password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters."
        )
    if password != confirm_password:
        errors.append("Passwords do not match.")
    return errors


def validate_post(title, content):
    """Validate blog post title and content."""
    errors = []
    if not title:
        errors.append("Post title is required.")
    elif len(title) > MAX_POST_TITLE_LEN:
        errors.append(f"Post title cannot exceed {MAX_POST_TITLE_LEN} characters.")

    if not content:
        errors.append("Post content is required.")
    elif len(content) > MAX_POST_CONTENT_LEN:
        errors.append(
            f"Post content cannot exceed {MAX_POST_CONTENT_LEN:,} characters."
        )
    return errors


def validate_comment(content):
    """Validate comment content."""
    if not content:
        return "Comment cannot be empty."
    if len(content) > MAX_COMMENT_LEN:
        return f"Comment cannot exceed {MAX_COMMENT_LEN:,} characters."
    return None


def create_app(test_config=None):
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=DEFAULT_DATABASE,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    if test_config is not None:
        app.config.update(test_config)

    init_db(app.config["DATABASE"])
    app.teardown_appcontext(close_db)

    def get_csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_hex(32)
            session["csrf_token"] = token
        return token

    @app.context_processor
    def inject_template_helpers():
        return {
            "csrf_token": get_csrf_token,
            "format_timestamp": format_timestamp,
            "build_excerpt": build_excerpt,
            "estimate_reading_time": estimate_reading_time,
        }

    @app.before_request
    def load_logged_in_user_and_verify_csrf():
        user_id = session.get("user_id")
        if user_id is None:
            g.user = None
        else:
            db = get_db(app)
            user = db.execute(
                "SELECT id, username, email, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if user is None:
                session.pop("user_id", None)
            g.user = user

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("csrf_token")
            submitted = request.form.get("csrf_token") or request.headers.get(
                "X-CSRF-Token"
            )
            if (
                not expected
                or not submitted
                or not hmac.compare_digest(str(expected), str(submitted))
            ):
                abort(
                    403,
                    description="Invalid or missing CSRF token. Please reload the page and try again.",
                )

    def login_required(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if g.user is None:
                flash("Please log in to continue.", "warning")
                next_target = request.path if request.method == "GET" else None
                if next_target and is_safe_redirect_url(next_target):
                    return redirect(url_for("login", next=next_target))
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped_view

    @app.route("/")
    def index():
        db = get_db(app)
        search_query = request.args.get("q", "").strip()

        base_sql = """
            SELECT
                posts.id,
                posts.user_id,
                posts.title,
                posts.content,
                posts.created_at,
                posts.updated_at,
                users.username AS author_username,
                COUNT(comments.id) AS comment_count
            FROM posts
            JOIN users ON posts.user_id = users.id
            LEFT JOIN comments ON comments.post_id = posts.id
        """

        if search_query:
            escaped = (
                search_query.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            pattern = f"%{escaped}%"
            posts = db.execute(
                base_sql
                + """
                WHERE posts.title LIKE ? ESCAPE '\\'
                   OR posts.content LIKE ? ESCAPE '\\'
                   OR users.username LIKE ? ESCAPE '\\'
                GROUP BY posts.id
                ORDER BY posts.created_at DESC, posts.id DESC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            posts = db.execute(
                base_sql
                + """
                GROUP BY posts.id
                ORDER BY posts.created_at DESC, posts.id DESC
                """
            ).fetchall()

        return render_template(
            "index.html", posts=posts, search_query=search_query
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user is not None:
            return redirect(url_for("index"))

        form_data = {"username": "", "email": ""}
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            form_data = {"username": username, "email": email}

            errors = validate_registration(
                username, email, password, confirm_password
            )
            db = get_db(app)

            if not errors:
                existing_username = db.execute(
                    "SELECT id FROM users WHERE username = ?", (username,)
                ).fetchone()
                if existing_username is not None:
                    errors.append("That username is already taken.")

                existing_email = db.execute(
                    "SELECT id FROM users WHERE email = ?", (email,)
                ).fetchone()
                if existing_email is not None:
                    errors.append("An account with that email already exists.")

            if errors:
                for err in errors:
                    flash(err, "error")
                return render_template("register.html", form_data=form_data), 400

            password_hash = generate_password_hash(password)
            try:
                db.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, password_hash),
                )
                db.commit()
            except sqlite3.IntegrityError:
                flash("Username or email is already registered.", "error")
                return render_template("register.html", form_data=form_data), 400

            flash("Account created successfully! Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form_data=form_data)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("index"))

        next_url = request.args.get("next", "")
        identifier = ""

        if request.method == "POST":
            identifier = request.form.get("identifier", "").strip()
            password = request.form.get("password", "")
            next_url = request.form.get("next", "").strip()

            if not identifier or not password:
                flash("Please enter both your username/email and password.", "error")
                return (
                    render_template(
                        "login.html", identifier=identifier, next_url=next_url
                    ),
                    400,
                )

            db = get_db(app)
            user = db.execute(
                """
                SELECT id, username, email, password_hash
                FROM users
                WHERE username = ? OR email = ?
                """,
                (identifier, identifier.lower()),
            ).fetchone()

            if user is None or not check_password_hash(
                user["password_hash"], password
            ):
                flash("Invalid username/email or password.", "error")
                return (
                    render_template(
                        "login.html", identifier=identifier, next_url=next_url
                    ),
                    401,
                )

            # Regenerate session state and CSRF token on login to prevent fixation.
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_hex(32)
            flash(f"Welcome back, {user['username']}!", "success")

            if is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for("index"))

        return render_template(
            "login.html", identifier=identifier, next_url=next_url
        )

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        session["csrf_token"] = secrets.token_hex(32)
        flash("You have been logged out.", "success")
        return redirect(url_for("index"))

    @app.route("/create", methods=["GET", "POST"])
    @login_required
    def create_post():
        title = ""
        content = ""

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            content = request.form.get("content", "").strip()

            errors = validate_post(title, content)
            if errors:
                for err in errors:
                    flash(err, "error")
                return (
                    render_template(
                        "create_post.html", title=title, content=content
                    ),
                    400,
                )

            db = get_db(app)
            cursor = db.execute(
                "INSERT INTO posts (user_id, title, content) VALUES (?, ?, ?)",
                (g.user["id"], title, content),
            )
            db.commit()
            flash("Blog post published successfully!", "success")
            return redirect(url_for("post_detail", post_id=cursor.lastrowid))

        return render_template("create_post.html", title=title, content=content)

    @app.route("/post/<int:post_id>")
    def post_detail(post_id):
        db = get_db(app)
        post = db.execute(
            """
            SELECT
                posts.id,
                posts.user_id,
                posts.title,
                posts.content,
                posts.created_at,
                posts.updated_at,
                users.username AS author_username
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.id = ?
            """,
            (post_id,),
        ).fetchone()

        if post is None:
            abort(404, description="The requested blog post could not be found.")

        comments = db.execute(
            """
            SELECT
                comments.id,
                comments.post_id,
                comments.user_id,
                comments.content,
                comments.created_at,
                users.username AS author_username
            FROM comments
            JOIN users ON comments.user_id = users.id
            WHERE comments.post_id = ?
            ORDER BY comments.created_at ASC, comments.id ASC
            """,
            (post_id,),
        ).fetchall()

        return render_template(
            "post_detail.html", post=post, comments=comments
        )

    @app.route("/post/<int:post_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_post(post_id):
        db = get_db(app)
        post = db.execute(
            "SELECT id, user_id, title, content FROM posts WHERE id = ?",
            (post_id,),
        ).fetchone()

        if post is None:
            abort(404, description="The requested blog post could not be found.")
        if post["user_id"] != g.user["id"]:
            abort(403, description="You do not have permission to edit this post.")

        title = post["title"]
        content = post["content"]

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            content = request.form.get("content", "").strip()

            errors = validate_post(title, content)
            if errors:
                for err in errors:
                    flash(err, "error")
                return (
                    render_template(
                        "edit_post.html",
                        post=post,
                        title=title,
                        content=content,
                    ),
                    400,
                )

            db.execute(
                """
                UPDATE posts
                SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (title, content, post_id),
            )
            db.commit()
            flash("Post updated successfully!", "success")
            return redirect(url_for("post_detail", post_id=post_id))

        return render_template(
            "edit_post.html", post=post, title=title, content=content
        )

    @app.route("/post/<int:post_id>/delete", methods=["POST"])
    @login_required
    def delete_post(post_id):
        db = get_db(app)
        post = db.execute(
            "SELECT id, user_id FROM posts WHERE id = ?", (post_id,)
        ).fetchone()

        if post is None:
            abort(404, description="The requested blog post could not be found.")
        if post["user_id"] != g.user["id"]:
            abort(
                403, description="You do not have permission to delete this post."
            )

        db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
        db.commit()
        flash("Post deleted successfully.", "success")
        return redirect(url_for("index"))

    @app.route("/post/<int:post_id>/comment", methods=["POST"])
    @login_required
    def add_comment(post_id):
        db = get_db(app)
        post = db.execute(
            "SELECT id FROM posts WHERE id = ?", (post_id,)
        ).fetchone()
        if post is None:
            abort(404, description="The requested blog post could not be found.")

        content = request.form.get("content", "").strip()
        error = validate_comment(content)
        if error:
            flash(error, "error")
            return redirect(f"{url_for('post_detail', post_id=post_id)}#comments")

        cursor = db.execute(
            "INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)",
            (post_id, g.user["id"], content),
        )
        db.commit()
        flash("Comment added!", "success")
        return redirect(
            f"{url_for('post_detail', post_id=post_id)}#comment-{cursor.lastrowid}"
        )

    @app.route("/comment/<int:comment_id>/delete", methods=["POST"])
    @login_required
    def delete_comment(comment_id):
        db = get_db(app)
        comment = db.execute(
            "SELECT id, post_id, user_id FROM comments WHERE id = ?",
            (comment_id,),
        ).fetchone()

        if comment is None:
            abort(404, description="The requested comment could not be found.")
        if comment["user_id"] != g.user["id"]:
            abort(
                403,
                description="You do not have permission to delete this comment.",
            )

        post_id = comment["post_id"]
        db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
        db.commit()
        flash("Comment deleted.", "success")
        return redirect(f"{url_for('post_detail', post_id=post_id)}#comments")

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(500)
    def handle_error(error):
        code = getattr(error, "code", 500)
        titles = {
            400: "Bad Request",
            403: "Access Denied",
            404: "Page Not Found",
            405: "Method Not Allowed",
            500: "Server Error",
        }
        description = getattr(
            error,
            "description",
            "An unexpected error occurred. Please try again.",
        )
        return (
            render_template(
                "error.html",
                code=code,
                title=titles.get(code, "Error"),
                description=description,
            ),
            code,
        )

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=port, debug=debug)
