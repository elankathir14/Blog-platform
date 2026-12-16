# Blog Platform with Comments

A clean, beginner-friendly full-stack web application built with **Python Flask**, **SQLite**, **HTML**, **CSS**, and **JavaScript**. Users can register accounts, log in securely, publish and manage blog posts, search articles, and engage in discussions through comments.

## Features

- **User Authentication**: Registration, login (by username or email), and logout using Flask sessions and Werkzeug password hashing.
- **Blog Publishing**: Create, view, edit, and delete blog posts. Only the post author can edit or delete their own posts.
- **Comments System**: Authenticated users can post comments beneath articles and delete their own comments.
- **Search & Filtering**: Server-side search (`?q=...`) paired with instant client-side filtering on the home feed.
- **Responsive Design**: Mobile-friendly layout with clean vanilla CSS, accessible navigation menu, and interactive JavaScript enhancements (live word/character counters, password toggles, dismissible alerts, and deletion confirmation modals).
- **Security**:
  - Werkzeug password hashing (`generate_password_hash` / `check_password_hash`)
  - Session-based authentication (`HttpOnly`, `SameSite=Lax` cookies)
  - Per-session CSRF token validation on all `POST` requests
  - Strict ownership checks for editing/deleting posts and deleting comments
  - Server-side input validation and Jinja2 auto-escaping against XSS
  - Safe local redirect validation on login

## Technology Stack

- **Backend**: Python, Flask, Werkzeug
- **Database**: SQLite (`database.db`, created automatically on startup)
- **Frontend**: HTML5 (Jinja2), CSS3, Vanilla JavaScript

## Project Structure

```text
Blog Platform/
├── app.py                  # Flask application, routes, auth, CSRF, and SQLite setup
├── database.db             # SQLite database (auto-created on first run)
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── static/
│   ├── style.css           # Responsive stylesheet
│   └── app.js              # Client-side UI enhancements
├── templates/
│   ├── base.html           # Shared layout, navbar, and flash notifications
│   ├── index.html          # Home page with post cards and search
│   ├── register.html       # User registration form
│   ├── login.html          # User login form
│   ├── create_post.html    # Create new post form
│   ├── edit_post.html      # Edit existing post form
│   ├── post_detail.html    # Individual post view and comments section
│   └── error.html          # Friendly HTTP error page
└── tests/
    └── test_app.py         # Automated pytest suite covering features and security
```

## Database Schema

The application automatically initializes three SQLite tables with foreign key constraints (`PRAGMA foreign_keys = ON`):

- **`users`**: `id`, `username` (unique), `email` (unique), `password_hash`, `created_at`
- **`posts`**: `id`, `user_id` (`REFERENCES users(id) ON DELETE CASCADE`), `title`, `content`, `created_at`, `updated_at`
- **`comments`**: `id`, `post_id` (`REFERENCES posts(id) ON DELETE CASCADE`), `user_id` (`REFERENCES users(id) ON DELETE CASCADE`), `content`, `created_at`

## Getting Started

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

*(On Windows, if `pip` is not on your PATH or blocked by policy, use `python -m pip install -r requirements.txt`.)*

### 2. Run the Application

```bash
python app.py
```

The SQLite database (`database.db`) will be initialized automatically if it does not already exist. Open your browser and visit:

```text
http://127.0.0.1:5000
```

### Optional Environment Variables

- `SECRET_KEY`: Set a persistent secret key for Flask sessions in production.
- `PORT`: Override the listening port (defaults to `5000`).
- `FLASK_DEBUG`: Set to `1` to enable Flask debug mode during local development.

## Running Tests

To run the automated test suite (with `pytest` installed):

```bash
python -m pytest -v
```
