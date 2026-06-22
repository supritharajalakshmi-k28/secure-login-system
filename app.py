import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)

# Security configurations
app.secret_key = os.environ.get('SECRET_KEY', 'dev_key_secure_login_system_987654321_change_in_prod')
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=1800  # 30 minutes session timeout
)

DATABASE = 'database.db'

@contextmanager
def get_db_connection():
    """Context manager that yields a database connection and ensures it is closed."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    """Initializes the database schema if it doesn't already exist."""
    with get_db_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()

# Run database initialization
init_db()

def login_required(f):
    """Decorator to protect routes that require authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def validate_email(email):
    """Checks if the email is in a valid format."""
    email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(email_regex, email) is not None

def validate_password(password):
    """
    Enforces password strength:
    - Minimum 8 characters
    - At least one letter
    - At least one number
    """
    if len(password) < 8:
        return False
    if not any(char.isalpha() for char in password):
        return False
    if not any(char.isdigit() for char in password):
        return False
    return True

@app.route('/')
def home():
    """Root route redirecting to dashboard if logged in, otherwise to login."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Handles new user registration."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Basic presence validation
        if not username or not email or not password or not confirm_password:
            flash('All fields are required.', 'danger')
            return render_template('register.html', username=username, email=email)

        # Length and complexity validations
        if len(username) < 3 or len(username) > 20:
            flash('Username must be between 3 and 20 characters.', 'danger')
            return render_template('register.html', username=username, email=email)

        if not username.isalnum():
            flash('Username must contain only alphanumeric characters.', 'danger')
            return render_template('register.html', username=username, email=email)

        if not validate_email(email):
            flash('Please enter a valid email address.', 'danger')
            return render_template('register.html', username=username, email=email)

        if not validate_password(password):
            flash('Password must be at least 8 characters long and contain both letters and numbers.', 'danger')
            return render_template('register.html', username=username, email=email)

        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('register.html', username=username, email=email)

        # Hash password and insert user securely
        password_hash = generate_password_hash(password)

        try:
            with get_db_connection() as conn:
                # Check duplicate username
                existing_user = conn.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()
                if existing_user:
                    flash('Username is already taken.', 'danger')
                    return render_template('register.html', username=username, email=email)

                # Check duplicate email
                existing_email = conn.execute('SELECT id FROM users WHERE email = ?', (email,)).fetchone()
                if existing_email:
                    flash('Email is already registered.', 'danger')
                    return render_template('register.html', username=username, email=email)

                conn.execute(
                    'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
                    (username, email, password_hash)
                )
                conn.commit()
            
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))

        except sqlite3.Error as e:
            app.logger.error(f"Database error during registration: {e}")
            flash('An unexpected error occurred. Please try again.', 'danger')
            return render_template('register.html', username=username, email=email)

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handles user login."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        login_input = request.form.get('login_input', '').strip()  # can be username or email
        password = request.form.get('password', '')

        if not login_input or not password:
            flash('Please fill in all fields.', 'danger')
            return render_template('login.html', login_input=login_input)

        try:
            with get_db_connection() as conn:
                # Query by username OR email securely
                user = conn.execute(
                    'SELECT * FROM users WHERE username = ? OR email = ?',
                    (login_input, login_input.lower())
                ).fetchone()

            if user and check_password_hash(user['password_hash'], password):
                # Set up session
                session.clear()  # prevent session fixation attacks
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['email'] = user['email']
                session.permanent = True  # use session lifetime config
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid username/email or password.', 'danger')
                return render_template('login.html', login_input=login_input)

        except sqlite3.Error as e:
            app.logger.error(f"Database error during login: {e}")
            flash('An unexpected error occurred. Please try again.', 'danger')
            return render_template('login.html', login_input=login_input)

    return render_template('login.html')

@app.route('/dashboard')
@login_required
def dashboard():
    """Renders the secure dashboard for authenticated users."""
    try:
        with get_db_connection() as conn:
            user = conn.execute('SELECT username, email, created_at FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        
        if not user:
            # Session mismatch or user deleted
            session.clear()
            flash('User session invalid. Please log in again.', 'danger')
            return redirect(url_for('login'))

        # Format date for UI
        formatted_date = datetime.strptime(user['created_at'], '%Y-%m-%d %H:%M:%S').strftime('%B %d, %Y')
        return render_template('dashboard.html', user=user, formatted_date=formatted_date)

    except sqlite3.Error as e:
        app.logger.error(f"Database error in dashboard: {e}")
        flash('Could not retrieve user data.', 'danger')
        return render_template('dashboard.html', user={'username': session['username'], 'email': session['email']}, formatted_date='N/A')

@app.route('/logout')
def logout():
    """Logs out the user and clears session data."""
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
