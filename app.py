"""
CTF Flag Submission Platform
Tech Stack: Python Flask, SQLAlchemy, Flask-Login, Flask-Limiter, Gunicorn, Jinja2, Vanilla CSS/JS
"""

import os
import re
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

from flask import (Flask, render_template, redirect, url_for, request,
                   flash, jsonify, session, abort)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.exc import IntegrityError
import hmac

# ── App Setup ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'ctf-dev-secret-change-in-prod')

# Database: set DATABASE_URL env var for PostgreSQL in production
# e.g. DATABASE_URL=postgresql://user:pass@localhost/ctfdb
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///ctf.db')
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Connection pool tuning — only for PostgreSQL
_is_postgres = _db_url.startswith('postgresql://')
if _is_postgres:
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
        'pool_size': 10,
        'max_overflow': 20,
        'pool_pre_ping': True,
    }

# ── Session cookie security ─────────────────────────────────────────────────────
app.config['SESSION_COOKIE_HTTPONLY'] = True       # No JS access to session cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'     # CSRF mitigation
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('HTTPS', '').lower() in ('1', 'true', 'yes')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access the challenges.'

# ── Rate limiter ────────────────────────────────────────────────────────────────────
# Use Redis if REDIS_URL is set (required for multi-worker Gunicorn)
# e.g. REDIS_URL=redis://localhost:6379
_limiter_storage = os.environ.get('REDIS_URL', 'memory://')
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=_limiter_storage,
)

# ── Security headers ───────────────────────────────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self';"
    )
    return response

# ── Safe redirect helper ──────────────────────────────────────────────────────────────────
def is_safe_url(target):
    """Prevent open-redirect via ?next= parameter."""
    ref_url = urlparse(request.host_url)
    test_url = urlparse(target)
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc


# ── IST timezone helper ──────────────────────────────────────────────────────────────────
from datetime import timezone
IST = timezone(timedelta(hours=5, minutes=30))

def to_ist(dt, fmt='%H:%M'):
    """Convert naive UTC datetime to IST and format it."""
    if dt is None:
        return '—'
    return dt.replace(tzinfo=timezone.utc).astimezone(IST).strftime(fmt)

# Register as Jinja2 filter
app.jinja_env.filters['ist'] = to_ist


# ── Models ───────────────────────────────────────────────────────────────────

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    total_points = db.Column(db.Integer, default=0)
    last_submission_time = db.Column(db.DateTime, nullable=True)
    is_admin = db.Column(db.Boolean, default=False, nullable=False, server_default='0')

    submissions = db.relationship('Submission', back_populates='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def solved_challenge_ids(self):
        return {s.challenge_id for s in self.submissions if s.is_correct}


# ── Admin decorator ───────────────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    @login_required
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated


class Challenge(db.Model):
    __tablename__ = 'challenges'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(128), nullable=False)
    points = db.Column(db.Integer, nullable=False)
    flag_string = db.Column(db.String(256), nullable=False)

    submissions = db.relationship('Submission', back_populates='challenge', lazy=True)


class Submission(db.Model):
    __tablename__ = 'submissions'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    challenge_id = db.Column(db.Integer, db.ForeignKey('challenges.id'), nullable=False)
    user = db.relationship('User', back_populates='submissions')
    challenge = db.relationship('Challenge', back_populates='submissions')
    submitted_flag = db.Column(db.String(256), nullable=False)
    submitted_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_correct = db.Column(db.Boolean, default=False)


class SiteConfig(db.Model):
    """Key-value store for admin-controlled site settings."""
    __tablename__ = 'site_config'
    key   = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.Text, nullable=False, default='')


def get_config(key, default=''):
    row = db.session.get(SiteConfig, key)
    return row.value if row else default


def set_config(key, value):
    row = db.session.get(SiteConfig, key)
    if row:
        row.value = value
    else:
        db.session.add(SiteConfig(key=key, value=value))
    db.session.commit()


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))



@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('challenges'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit('20 per minute', methods=['POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('challenges'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            flash('Username and password are required.', 'error')
            return redirect(url_for('register'))

        # Normalise to lowercase so Admin == admin == ADMIN
        username = username.lower()

        if len(username) < 3 or len(username) > 32:
            flash('Username must be 3–32 characters.', 'error')
            return redirect(url_for('register'))

        if not re.match(r'^[a-z0-9_]+$', username):
            flash('Username may only contain letters, numbers, and underscores.', 'error')
            return redirect(url_for('register'))

        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'error')
            return redirect(url_for('register'))

        # Case-insensitive uniqueness check
        existing = db.session.execute(
            db.select(User).where(db.func.lower(User.username) == username)
        ).scalar_one_or_none()
        if existing:
            flash('That username is already taken.', 'error')
            return redirect(url_for('register'))

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash('That username is already taken.', 'error')
            return redirect(url_for('register'))

        session.clear()              # fresh session for new account
        login_user(user)

        return redirect(url_for('challenges'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('20 per minute', methods=['POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('challenges'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        user = db.session.execute(db.select(User).filter_by(username=username)).scalar_one_or_none()
        if user and user.check_password(password):
            session.clear()          # prevent session fixation
            login_user(user)
            next_page = request.args.get('next')
            if next_page and is_safe_url(next_page):
                return redirect(next_page)
            return redirect(url_for('challenges'))
        else:
            flash('Invalid username or password.', 'error')
            return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    session.clear()
    return redirect(url_for('index'))


@app.route('/challenges')
@login_required
def challenges():
    all_challenges = db.session.execute(db.select(Challenge).order_by(Challenge.id.asc())).scalars().all()
    solved_ids = current_user.solved_challenge_ids()
    return render_template('challenges.html',
                           challenges=all_challenges,
                           solved_ids=solved_ids)


@app.route('/submit', methods=['POST'])
@login_required
@limiter.limit('30 per minute')  # per-user flag submissions
def submit_flag():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'status': 'error', 'message': 'Invalid request.'}), 400

    challenge_id   = data.get('challenge_id')
    submitted_flag = (data.get('flag') or '').strip()

    # ── Input validation ──────────────────────────────────────────────────
    if not challenge_id or not isinstance(challenge_id, int):
        return jsonify({'status': 'error', 'message': 'Invalid challenge ID.'}), 400

    # Reject obviously malformed flags early (before any DB hit)
    FLAG_RE = re.compile(r'^[\x20-\x7E]{1,256}$')  # printable ASCII, max 256 chars
    if not submitted_flag or not FLAG_RE.match(submitted_flag):
        return jsonify({'status': 'error', 'message': 'Invalid flag format.'}), 400

    challenge = db.session.get(Challenge, challenge_id)
    if not challenge:
        return jsonify({'status': 'error', 'message': 'Challenge not found.'}), 404

    # Already solved?
    already_solved = db.session.execute(
        db.select(Submission).filter_by(
            user_id=current_user.id,
            challenge_id=challenge_id,
            is_correct=True
        )
    ).scalar_one_or_none()

    if already_solved:
        return jsonify({'status': 'already_solved',
                        'message': 'You already solved this challenge!'})

    # ── Timing-safe comparison (prevents timing side-channel attacks) ─────
    is_correct = hmac.compare_digest(
        submitted_flag.encode('utf-8'),
        challenge.flag_string.encode('utf-8')
    )

    submission = Submission(
        user_id=current_user.id,
        challenge_id=challenge_id,
        submitted_flag=submitted_flag[:512],  # truncate stored value
        submitted_at=datetime.utcnow(),
        is_correct=is_correct,
    )
    db.session.add(submission)

    if is_correct:
        current_user.total_points += challenge.points
        current_user.last_submission_time = datetime.utcnow()
        db.session.add(current_user)

    db.session.commit()

    if is_correct:
        return jsonify({
            'status': 'correct',
            'message': 'Flag accepted!',
        })
    else:
        return jsonify({'status': 'incorrect', 'message': 'Wrong flag. Keep trying!'})


@app.route('/leaderboard')
@login_required
def leaderboard():
    users = db.session.execute(
        db.select(User).filter(User.total_points > 0, User.is_admin == False)
        .order_by(User.total_points.desc(), User.last_submission_time.asc())
    ).scalars().all()

    # Also include non-admin users with 0 points (after those with points)
    zero_users = db.session.execute(
        db.select(User).filter(User.total_points == 0, User.is_admin == False)
        .order_by(User.username.asc())
    ).scalars().all()

    all_users = users + zero_users
    return render_template('leaderboard.html',
                           users=users,
                           all_users=all_users,
                           current_user=current_user)


@app.route('/api/leaderboard')
@login_required
def api_leaderboard():
    """JSON endpoint for live leaderboard polling."""
    users = db.session.execute(
        db.select(User).filter(User.is_admin == False)
        .order_by(User.total_points.desc(), User.last_submission_time.asc())
    ).scalars().all()
    return jsonify([{
        'id':       u.id,
        'username': u.username,
        'points':   u.total_points,
        'flags':    sum(1 for s in u.submissions if s.is_correct),
        'last': to_ist(u.last_submission_time) if u.last_submission_time else None,
    } for u in users])



@app.route('/api/my-progress')
@login_required
def api_my_progress():
    """Returns current user's solved challenge IDs and stats for live polling."""
    solved_ids = list(current_user.solved_challenge_ids())
    total = db.session.execute(db.select(db.func.count(Challenge.id))).scalar()
    return jsonify({
        'solved_ids': solved_ids,
        'total':      total,
        'solved':     len(solved_ids),
        'remaining':  total - len(solved_ids),
    })


@app.route('/profile')
@login_required
def profile():
    solved = db.session.execute(
        db.select(Submission).filter_by(user_id=current_user.id, is_correct=True)
        .order_by(Submission.submitted_at.desc())
    ).scalars().all()
    return render_template('profile.html', solved=solved)


@app.route('/download/machine')
@login_required
def download_machine():
    """Redirect to the machine download URL set by admin, falling back to env var."""
    from flask import send_from_directory
    # DB value takes priority over env var
    download_url = get_config('machine_download_url') or os.environ.get('MACHINE_DOWNLOAD_URL', '')
    if download_url:
        return redirect(download_url)
    # Fallback: serve a local file from static/downloads/
    downloads_dir = os.path.join(app.root_path, 'static', 'downloads')
    if os.path.isdir(downloads_dir):
        files = [f for f in os.listdir(downloads_dir) if not f.startswith('.')]
        if files:
            return send_from_directory(downloads_dir, files[0], as_attachment=True)
    flash('Machine download is not available yet. Check back soon!', 'error')
    return redirect(url_for('challenges'))

# ── Admin Panel ───────────────────────────────────────────────────────────────

@app.route('/admin')
@admin_required
def admin_dashboard():
    challenges = db.session.execute(
        db.select(Challenge).order_by(Challenge.id.asc())
    ).scalars().all()
    users = db.session.execute(
        db.select(User).order_by(User.username.asc())
    ).scalars().all()
    machine_url = get_config('machine_download_url')
    return render_template('admin.html', challenges=challenges, users=users,
                           machine_url=machine_url)


@app.route('/admin/challenge/new', methods=['POST'])
@admin_required
def admin_add_challenge():
    title       = request.form.get('title', '').strip()
    flag_string = request.form.get('flag_string', '').strip()
    try:
        points = int(request.form.get('points', 100))
    except ValueError:
        flash('Points must be a number.', 'error')
        return redirect(url_for('admin_dashboard'))

    if not title or not flag_string:
        flash('Title and flag are required.', 'error')
        return redirect(url_for('admin_dashboard'))

    ch = Challenge(title=title, flag_string=flag_string, points=points)
    db.session.add(ch)
    db.session.commit()
    flash(f'Challenge "{title}" created.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/challenge/<int:cid>', methods=['POST'])
@admin_required
def admin_edit_challenge(cid):
    challenge = db.session.get(Challenge, cid)
    if not challenge:
        abort(404)

    title       = request.form.get('title', '').strip()
    flag_string = request.form.get('flag_string', '').strip()
    points_raw  = request.form.get('points', '').strip()

    if not title or not flag_string:
        flash('Title and flag are required.', 'error')
        return redirect(url_for('admin_dashboard'))

    try:
        points = int(points_raw)
        if points < 1:
            raise ValueError
    except (ValueError, TypeError):
        flash('Points must be a positive number.', 'error')
        return redirect(url_for('admin_dashboard'))

    challenge.title       = title
    challenge.flag_string = flag_string
    challenge.points      = points
    db.session.add(challenge)
    db.session.commit()
    flash(f'Challenge "{challenge.title}" updated.', 'success')
    return redirect(url_for('admin_dashboard') + f'#challenge-{cid}')



@app.route('/admin/challenge/<int:cid>/delete', methods=['POST'])
@admin_required
def admin_delete_challenge(cid):
    challenge = db.session.get(Challenge, cid)
    if not challenge:
        abort(404)
    title = challenge.title
    # Remove all submissions for this challenge first
    db.session.execute(db.delete(Submission).where(Submission.challenge_id == cid))
    db.session.delete(challenge)
    db.session.commit()
    flash(f'Challenge "{title}" deleted.', 'error')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/user/<int:uid>/delete', methods=['POST'])
@admin_required
def admin_delete_user(uid):
    if uid == current_user.id:
        flash('You cannot delete your own account.', 'error')
        return redirect(url_for('admin_dashboard'))
    user = db.session.get(User, uid)
    if not user:
        abort(404)
    db.session.execute(db.delete(Submission).where(Submission.user_id == uid))
    db.session.delete(user)
    db.session.commit()
    flash(f'User "{user.username}" removed.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/user/<int:uid>/reset', methods=['POST'])
@admin_required
def admin_reset_user(uid):
    user = db.session.get(User, uid)
    if not user:
        abort(404)
    db.session.execute(db.delete(Submission).where(Submission.user_id == uid))
    user.total_points = 0
    user.last_submission_time = None
    db.session.add(user)
    db.session.commit()
    flash(f'Score for "{user.username}" reset.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/settings', methods=['POST'])
@admin_required
def admin_update_settings():
    """Save site-wide settings from the admin panel."""
    machine_url = request.form.get('machine_download_url', '').strip()
    set_config('machine_download_url', machine_url)
    flash('Settings saved.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403


# ── Init ──────────────────────────────────────────────────────────────────────
# Runs under ANY launcher (Gunicorn, dev server, Docker, etc.)

def _has_column(conn, table, column):
    """Check if a column exists — works for both SQLite and PostgreSQL."""
    if _is_postgres:
        sql = db.text(
            "SELECT 1 FROM information_schema.columns "
            "WHERE table_name=:t AND column_name=:c"
        )
        return conn.execute(sql, {'t': table, 'c': column}).fetchone() is not None
    else:
        rows = conn.execute(db.text(f'PRAGMA table_info({table})')).fetchall()
        return any(row[1] == column for row in rows)


def _startup():
    """Create tables, run migrations, and grant admin. Safe to call multiple times."""
    db.create_all()

    with db.engine.connect() as conn:
        # 1. Add is_admin column if missing
        try:
            if not _has_column(conn, 'users', 'is_admin'):
                conn.execute(db.text('ALTER TABLE users ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT 0'))
                conn.commit()
        except Exception as e:
            print(f'[!] is_admin migration: {e}')

        # 2. Rebuild challenges table if stale columns exist (SQLite only)
        # PostgreSQL: db.create_all() creates the correct schema from the model
        if not _is_postgres:
            try:
                stale = any(_has_column(conn, 'challenges', c)
                            for c in ('description', 'category', 'difficulty'))
                if stale:
                    print('[*] Migrating challenges table (SQLite)...')
                    conn.execute(db.text(
                        'CREATE TABLE IF NOT EXISTS challenges_new '
                        '(id INTEGER PRIMARY KEY, title VARCHAR(128) NOT NULL, '
                        ' points INTEGER NOT NULL, flag_string VARCHAR(256) NOT NULL)'
                    ))
                    conn.execute(db.text(
                        'INSERT INTO challenges_new (id, title, points, flag_string) '
                        'SELECT id, title, points, flag_string FROM challenges'
                    ))
                    conn.execute(db.text('DROP TABLE challenges'))
                    conn.execute(db.text('ALTER TABLE challenges_new RENAME TO challenges'))
                    conn.commit()
                    print('[+] challenges table migrated.')
            except Exception as e:
                print(f'[!] challenges migration error: {e}')

    # ── Admin account bootstrap ───────────────────────────────────────────
    # Controlled by ADMIN_USERNAME and ADMIN_PASSWORD env vars.
    # If the account doesn't exist it is created automatically.
    # If it exists, is_admin is ensured and password is updated if ADMIN_PASSWORD is set.
    admin_name = os.environ.get('ADMIN_USERNAME', 'admin').strip()
    admin_pass = os.environ.get('ADMIN_PASSWORD', '').strip()
    admin_user = db.session.execute(
        db.select(User).where(db.func.lower(User.username) == admin_name.lower())
    ).scalar_one_or_none()

    if admin_user is None and admin_pass:
        # Create admin account from scratch
        admin_user = User(
            username=admin_name,
            password_hash=generate_password_hash(admin_pass),
            is_admin=True,
        )
        db.session.add(admin_user)
        db.session.commit()
        print(f'[+] Admin account created: {admin_name}')
    elif admin_user:
        changed = False
        if not admin_user.is_admin:
            admin_user.is_admin = True
            changed = True
        if admin_pass and not check_password_hash(admin_user.password_hash, admin_pass):
            admin_user.password_hash = generate_password_hash(admin_pass)
            changed = True
            print(f'[+] Admin password updated: {admin_name}')
        if changed:
            db.session.add(admin_user)
            db.session.commit()
            print(f'[+] Admin account configured: {admin_name}')


# Run at startup — works with Gunicorn, Docker, dev server, pytest
with app.app_context():
    _startup()


if __name__ == '__main__':
    # Dev server only - use Gunicorn in production: gunicorn -c gunicorn.conf.py app:app
    app.run(
        host='0.0.0.0',
        debug=os.environ.get('FLASK_DEBUG', '0') == '1',
        port=int(os.environ.get('PORT', 5000))
    )
