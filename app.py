"""
CTF Flag Submission Platform
Tech Stack: Python Flask, SQLAlchemy (SQLite), Flask-Login, Flask-Limiter, Jinja2, Vanilla CSS/JS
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

# ── App Setup ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'ctf-dev-secret-change-in-prod')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ctf.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# ── Session cookie security ─────────────────────────────────────────────────────
app.config['SESSION_COOKIE_HTTPONLY'] = True       # No JS access to session cookie
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'     # CSRF mitigation
app.config['SESSION_COOKIE_SECURE'] = False        # Set True in HTTPS prod
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access the challenges.'

# ── Rate limiter ────────────────────────────────────────────────────────────────────
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],           # No global limit; applied per route
    storage_uri='memory://',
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
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(64), nullable=False, default='Misc')
    points = db.Column(db.Integer, nullable=False)
    flag_string = db.Column(db.String(256), nullable=False)
    difficulty = db.Column(db.String(16), nullable=False, default='Easy')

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


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ── Seed Data ────────────────────────────────────────────────────────────────

CHALLENGES_SEED = [
    # Web (Easy)
    {
        "title": "Cookie Monster",
        "description": (
            "The admin forgot to protect the cookie jar. "
            "Inspect your browser's cookies on <code>http://example-ctf.local/login</code> "
            "and find the hidden value stored in the <em>secret</em> cookie."
        ),
        "category": "Web",
        "points": 100,
        "difficulty": "Easy",
        "flag_string": "BT{c00k13s_4r3_d3l1c10us}",
    },
    # Web (Medium)
    {
        "title": "SQL Sleuth",
        "description": (
            "A login form at <code>/admin</code> is vulnerable to classic SQL injection. "
            "Bypass authentication and retrieve the flag hidden in the <em>secrets</em> table."
        ),
        "category": "Web",
        "points": 300,
        "difficulty": "Medium",
        "flag_string": "BT{1nj3ct10n_1s_n0t_4_v4ccin3}",
    },
    # Web (Hard)
    {
        "title": "XSS Labyrinth",
        "description": (
            "The comment section of a blog has multiple XSS filters. "
            "Chain together reflected and stored XSS to steal the admin's session token "
            "from <code>document.cookie</code>."
        ),
        "category": "Web",
        "points": 500,
        "difficulty": "Hard",
        "flag_string": "BT{x55_f1lt3r5_4r3_m34nt_t0_b3_br0k3n}",
    },
    # Crypto (Easy)
    {
        "title": "Caesar's Last Words",
        "description": (
            "Decode this ciphertext and find the flag: "
            "<code>OA{ebgngr_zr_evtug_ebhaq}</code>. "
            "The shift is a classic."
        ),
        "category": "Cryptography",
        "points": 100,
        "difficulty": "Easy",
        "flag_string": "BT{rotate_me_right_round}",
    },
    # Crypto (Medium)
    {
        "title": "Base Confusion",
        "description": (
            "The flag has been encoded multiple times. Start here: "
            "<code>Vm14U1ExSXdNVWRXYmtaVFlsVndjbFl3V2t0alZsSlhWR3QwV0ZKc1NqRldiWGhQVlRGS2MxTlViRmROYWtaSVZtcEtTMU5HVm5OaVJtUlhUVEZLU1ZkWGVHOVZNV1J5VFZoU1ZHRXlhRzlWYlRWRFZFWmFkR1ZIT1ZkTlZXdzFWa2MxUzFZeVNsZFRiR3hYVW5wV1VGWnFSbmRTVmtaellVWlNhVkp1UWxkV1YzQkxZakZhU0ZOc1pGTmlSa3BvVm14U1YwNUdaRlZTYlhST1ZteHdXbFpYTVRSaFIwVjRWMjFzV21KSFVraFhWbHBhWlZkT1NWWnNjR2hoZWxaNlZtMTBZV0l4U1hsVWJHUlVZV3hLY2xWdGRIZGxiRlpYV2taa1YxWnNjSGxXTWpWTFZERmtTR1I2UVZkV00yaFVWbXBCZUZkR1VuTlZiWEJPVm01Q05sWlVTakJoTWtaWFZtNUthbEp0YUZkWmEyUnZWREZzVjFwRlpGaFdNRnBIV1ZST2IxWXhXbk5UYkd4WFRXcEZNRlpxUms5amJVNUhZVWRzVTAxVmJETldiWFJyVlRGa1NGWlliR3RTYlZKWVZGUkNTMVpXV2xoT1ZVNVdZWHBHV2xsVlZqUlhSbHB5WTBoS1dtVnJOVlJaVkVaS1pERTlQUT09</code>"
        ),
        "category": "Cryptography",
        "points": 300,
        "difficulty": "Medium",
        "flag_string": "BT{b4se_enc0d1ng_1s_n0t_encryp710n}",
    },
    # Crypto (Hard)
    {
        "title": "RSA Rookie Mistake",
        "description": (
            "Two messages were encrypted with the same RSA public key <em>and</em> the same small exponent <em>e=3</em>. "
            "Given <code>n</code>, <code>c1</code>, and <code>c2</code>, recover the plaintext flag using Håstad's broadcast attack."
        ),
        "category": "Cryptography",
        "points": 500,
        "difficulty": "Hard",
        "flag_string": "BT{h4st4d_br04dc4st_4tt4ck_ftw}",
    },
    # Forensics (Easy)
    {
        "title": "Metadata Miner",
        "description": (
            "A JPEG image was uploaded to a file-sharing service. The photographer was careless — "
            "the flag is hiding in the EXIF metadata. Use <code>exiftool image.jpg</code> to find it."
        ),
        "category": "Forensics",
        "points": 100,
        "difficulty": "Easy",
        "flag_string": "BT{3x1f_t4gs_r3v34l_s3cr3ts}",
    },
    # Forensics (Medium)
    {
        "title": "Steganography 101",
        "description": (
            "There's a PNG that looks completely ordinary. But <code>strings</code>, <code>zsteg</code>, "
            "and your curiosity say otherwise. Something is hidden in the least-significant bits."
        ),
        "category": "Forensics",
        "points": 300,
        "difficulty": "Medium",
        "flag_string": "BT{l5b_h1d3s_th3_tru7h}",
    },
    # Reverse Engineering (Medium)
    {
        "title": "Crackme 0x01",
        "description": (
            "A Linux ELF binary prompts for a password. Disassemble it with Ghidra or radare2. "
            "The correct password <em>is</em> the flag. No brute-force needed — read the code."
        ),
        "category": "Reverse Engineering",
        "points": 300,
        "difficulty": "Medium",
        "flag_string": "BT{r3v3rs3_3ng1n33r1ng_unl0ck3d}",
    },
    # Reverse Engineering (Hard)
    {
        "title": "Anti-Debug Nightmare",
        "description": (
            "This binary detects debuggers, obfuscates its control flow, and packs itself. "
            "Bypass all three anti-analysis techniques to reach the flag-printing routine."
        ),
        "category": "Reverse Engineering",
        "points": 500,
        "difficulty": "Hard",
        "flag_string": "BT{4nt1_d3bug_byp4ss_m4st3r}",
    },
    # Pwn (Medium)
    {
        "title": "Stack Smasher",
        "description": (
            "Classic stack buffer overflow. The binary has no stack canary and no PIE. "
            "Overflow the buffer, overwrite the return address, and jump to <code>win()</code>."
        ),
        "category": "Pwn",
        "points": 300,
        "difficulty": "Medium",
        "flag_string": "BT{r3turn_0r13nt3d_pr0gr4mm1ng}",
    },
    # Pwn (Hard)
    {
        "title": "Format String Frenzy",
        "description": (
            "A printf() call directly uses attacker-controlled input as its format string. "
            "Leak a stack address, defeat ASLR, then overwrite <code>__free_hook</code> "
            "to get a shell and read <code>/flag.txt</code>."
        ),
        "category": "Pwn",
        "points": 500,
        "difficulty": "Hard",
        "flag_string": "BT{pr1ntf_1s_4_w34p0n}",
    },
]


def seed_challenges():
    if db.session.execute(db.select(db.func.count(Challenge.id))).scalar() == 0:
        for data in CHALLENGES_SEED:
            ch = Challenge(**data)
            db.session.add(ch)
        db.session.commit()
        print(f"[+] Seeded {len(CHALLENGES_SEED)} challenges.")


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('challenges'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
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
@limiter.limit('10 per minute')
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
    all_challenges = db.session.execute(db.select(Challenge).order_by(Challenge.points.asc())).scalars().all()
    solved_ids = current_user.solved_challenge_ids()
    return render_template('challenges.html',
                           challenges=all_challenges,
                           solved_ids=solved_ids)


@app.route('/submit', methods=['POST'])
@login_required
@limiter.limit('10 per minute')
def submit_flag():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'status': 'error', 'message': 'Invalid request.'}), 400

    challenge_id = data.get('challenge_id')
    submitted_flag = (data.get('flag') or '').strip()

    # Basic input guard
    if not challenge_id or not isinstance(challenge_id, int):
        return jsonify({'status': 'error', 'message': 'Invalid challenge ID.'}), 400
    if not submitted_flag or len(submitted_flag) > 512:
        return jsonify({'status': 'error', 'message': 'Invalid flag.'}), 400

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

    is_correct = (submitted_flag == challenge.flag_string)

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
        'flags':    sum(1 for s in u.submissions if s.is_correct),
        'last': to_ist(u.last_submission_time) if u.last_submission_time else None,
    } for u in users])



@app.route('/profile')
@login_required
def profile():
    solved = db.session.execute(
        db.select(Submission).filter_by(user_id=current_user.id, is_correct=True)
        .order_by(Submission.submitted_at.desc())
    ).scalars().all()
    return render_template('profile.html', solved=solved)


# ── Admin Panel ───────────────────────────────────────────────────────────────

@app.route('/admin')
@admin_required
def admin_dashboard():
    challenges = db.session.execute(
        db.select(Challenge).order_by(Challenge.points.asc())
    ).scalars().all()
    users = db.session.execute(
        db.select(User).order_by(User.username.asc())
    ).scalars().all()
    return render_template('admin.html', challenges=challenges, users=users)


@app.route('/admin/challenge/new', methods=['POST'])
@admin_required
def admin_add_challenge():
    title       = request.form.get('title', '').strip()
    description = request.form.get('description', '').strip()
    flag_string = request.form.get('flag_string', '').strip()
    category    = request.form.get('category', 'Misc').strip()
    difficulty  = request.form.get('difficulty', 'Easy').strip()
    try:
        points = int(request.form.get('points', 100))
    except ValueError:
        flash('Points must be a number.', 'error')
        return redirect(url_for('admin_dashboard'))

    if not title or not flag_string:
        flash('Title and flag are required.', 'error')
        return redirect(url_for('admin_dashboard'))

    ch = Challenge(title=title, description=description,
                   flag_string=flag_string, category=category,
                   difficulty=difficulty, points=points)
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
    challenge.title       = request.form.get('title', challenge.title).strip()
    challenge.description = request.form.get('description', challenge.description).strip()
    challenge.flag_string = request.form.get('flag_string', challenge.flag_string).strip()
    challenge.points      = int(request.form.get('points', challenge.points))
    challenge.difficulty  = request.form.get('difficulty', challenge.difficulty).strip()
    db.session.commit()
    flash(f'Challenge "{challenge.title}" updated.', 'success')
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
    db.session.commit()
    flash(f'Score for "{user.username}" reset.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403


# ── Init ──────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        # Migrate: add is_admin column to existing DBs without it
        with db.engine.connect() as conn:
            try:
                conn.execute(db.text('ALTER TABLE users ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT 0'))
                conn.commit()
            except Exception:
                pass  # column already exists

        seed_challenges()

        # Grant admin to ADMIN_USERNAME env var (default: 'admin')
        admin_name = os.environ.get('ADMIN_USERNAME', 'admin').lower()
        admin_user = db.session.execute(
            db.select(User).where(db.func.lower(User.username) == admin_name)
        ).scalar_one_or_none()
        if admin_user and not admin_user.is_admin:
            admin_user.is_admin = True
            db.session.commit()
            print(f'[+] Admin granted to: {admin_name}')

    app.run(host='0.0.0.0', debug=True, port=5000)
