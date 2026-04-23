import os
from flask import Blueprint, request, render_template, redirect, url_for, session, abort
from urllib.parse import urlparse, urljoin
import bcrypt
from db import get_db  # ajusta según tu estructura real

auth = Blueprint('auth', __name__)


# -----------------------------
# 🔒 VALIDACIONES Y SEGURIDAD
# -----------------------------

def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc


def validate_username(username):
    return username.isalnum()


# -----------------------------
# 🔐 LOGIN
# -----------------------------

@auth.route('/login', methods=['GET', 'POST'])
def login():
    db = get_db()

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # Validación básica
        if not validate_username(username):
            return "Invalid username", 400

        # Query segura
        user = db.execute(
            "SELECT id, username, password, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if user and bcrypt.checkpw(password.encode(), user['password'].encode()):
            session.clear()
            session['user_id'] = user['id']
            session['role'] = user['role']

            next_url = request.args.get('next')

            if not next_url or not is_safe_url(next_url):
                next_url = url_for('dashboard')

            return redirect(next_url)

        return "Invalid credentials", 401

    return render_template('login.html')


# -----------------------------
# 🚪 LOGOUT
# -----------------------------

@auth.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('auth.login'))