
from flask import (
    Flask, render_template, render_template_string,
    request, redirect, url_for, flash, session, send_file
)
from flask_login import (
    UserMixin, login_user, logout_user,
    login_required, current_user
)
from datetime import datetime, timedelta

from config import Config
from database import db, login_manager

from security.password_security import (
    hash_password,
    verify_password,
    check_password_strength,
    check_breached_password
)

from security.access_control import role_required
from auth.mfa import (
    generate_mfa_secret,
    generate_qr_code,
    verify_mfa_code
)
from auth.biometric import (
    create_biometric_template,
    verify_biometric
)

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
login_manager.init_app(app)


# DATABASE MODEL

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="user")
    failed_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    mfa_secret = db.Column(db.String(32), nullable=True)
    mfa_enabled = db.Column(db.Boolean, default=False)
    biometric_template = db.Column(db.String(64), nullable=True)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


with app.app_context():
    db.create_all()


# HOME

@app.route("/")
def home():
    return redirect(url_for("login"))


# SIMULATED OAUTH 2.0 DEMONSTRATION

import secrets

@app.route("/oauth/demo")
def oauth_demo():
    state = secrets.token_urlsafe(16)
    session["oauth_state"] = state

    return redirect(url_for("oauth_provider", state=state))


@app.route("/oauth/mock-provider")
def oauth_provider():
    state = request.args.get("state")

    if not state or state != session.get("oauth_state"):
        session.pop("oauth_state", None)
        flash("OAuth state validation failed.")
        return redirect(url_for("login"))

    return redirect(
        url_for(
            "oauth_callback",
            code="demo_auth_code",
            state=state
        )
    )


@app.route("/oauth/callback")
def oauth_callback():
    expected_state = session.pop("oauth_state", None)
    received_state = request.args.get("state")
    code = request.args.get("code")

    if not expected_state or expected_state != received_state or not code:
        flash("OAuth authorization failed.")
        return redirect(url_for("login"))

    username = "oauth_demo_user"
    user = User.query.filter_by(username=username).first()

    if not user:
        user = User(
            username=username,
            password_hash=hash_password("OAuthDemoOnly123!"),
            role="user"
        )
        db.session.add(user)
        db.session.commit()

    login_user(user)
    flash("Simulated OAuth demonstration successful.")
    return redirect(url_for("dashboard"))

# REGISTRATION

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.")
            return redirect(url_for("register"))

        strong, checks = check_password_strength(password)

        if not strong:
            flash("Password must contain at least 12 characters, uppercase, lowercase, digit and special character.")
            return redirect(url_for("register"))

        breach_count = check_breached_password(password)

        if breach_count is None:
            flash("Password security service unavailable. Try again.")
            return redirect(url_for("register"))

        if breach_count > 0:
            flash("This password has appeared in known data breaches.")
            return redirect(url_for("register"))

        user = User(
            username=username,
            password_hash=hash_password(password),
            role="user"
        )

        db.session.add(user)
        db.session.commit()

        flash("Registration successful. Please log in.")
        return redirect(url_for("login"))

    return render_template("register.html")


# LOGIN

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        if user and user.locked_until:
            if datetime.utcnow() < user.locked_until:
                flash("Account locked. Please try again later.")
                return redirect(url_for("login"))

            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()

        if user and verify_password(user.password_hash, password):

            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()

            if user.mfa_enabled:
                session.clear()
                session["pending_user_id"] = user.id
                return redirect(url_for("verify_mfa"))

            login_user(user)
            return redirect(url_for("dashboard"))

        if user:
            user.failed_attempts += 1

            if user.failed_attempts >= app.config["MAX_LOGIN_ATTEMPTS"]:
                user.locked_until = datetime.utcnow() + timedelta(
                    seconds=app.config["LOCKOUT_DURATION"]
                )

            db.session.commit()

        flash("Invalid username or password.")

    return render_template("login.html")


# MFA SETUP

@app.route("/mfa/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():

    if not current_user.mfa_secret:
        current_user.mfa_secret = generate_mfa_secret()
        db.session.commit()

    secret = current_user.mfa_secret

    generate_qr_code(current_user.username, secret)

    if request.method == "POST":

        code = request.form.get("code", "")

        if verify_mfa_code(secret, code):

            current_user.mfa_enabled = True
            db.session.commit()

            flash("MFA successfully enabled.")
            return redirect(url_for("dashboard"))

        flash("Invalid verification code.")

    return render_template(
        "mfa_setup.html",
        secret=secret
    )


# MFA QR CODE

@app.route("/mfa/qr")
@login_required
def mfa_qr():

    if not current_user.mfa_secret:
        return redirect(url_for("mfa_setup"))

    return send_file(
        "screenshots/mfa_qr.png",
        mimetype="image/png"
    )


# MFA VERIFICATION

@app.route("/mfa/verify", methods=["GET", "POST"])
def verify_mfa():

    user_id = session.get("pending_user_id")

    if not user_id:
        return redirect(url_for("login"))

    user = db.session.get(User, user_id)

    if not user or not user.mfa_enabled:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":

        code = request.form.get("code", "")

        if verify_mfa_code(user.mfa_secret, code):

            session.pop("pending_user_id", None)

            if user.biometric_template:
                session["pending_biometric_user_id"] = user.id
                return redirect(url_for("biometric_verify"))

            login_user(user)
            return redirect(url_for("dashboard"))

        flash("Invalid authentication code.")

    return render_template("mfa_verify.html")


# BIOMETRIC ENROLLMENT (SIMULATED)

@app.route("/biometric/setup", methods=["GET", "POST"])
@login_required
def biometric_setup():

    if request.method == "POST":

        sample = request.form.get("sample", "").strip()

        if len(sample) < 6:
            flash("Enter a sample identifier with at least 6 characters.")
        else:
            current_user.biometric_template = (
                create_biometric_template(sample)
            )

            db.session.commit()

            flash("Simulated biometric enrollment successful.")
            return redirect(url_for("dashboard"))

    return render_template_string("""
        <h2>Simulated Biometric Enrollment</h2>
        <p>Enter a sample biometric identifier for this demonstration.</p>
        <form method="POST">
            <input name="sample" placeholder="BIO-SAMPLE-001" required>
            <button type="submit">Enroll Biometric</button>
        </form>
    """)


# BIOMETRIC VERIFICATION

@app.route("/biometric/verify", methods=["GET", "POST"])
def biometric_verify():

    user_id = session.get("pending_biometric_user_id")

    if not user_id:
        return redirect(url_for("login"))

    user = db.session.get(User, user_id)

    if not user or not user.biometric_template:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":

        sample = request.form.get("sample", "")

        if verify_biometric(
            sample,
            user.biometric_template
        ):

            session.pop("pending_biometric_user_id", None)
            login_user(user)

            return redirect(url_for("dashboard"))

        flash("Biometric verification failed.")

    return render_template_string("""
        <h2>Biometric Verification</h2>
        <p>Enter your enrolled sample identifier.</p>

        {% with messages = get_flashed_messages() %}
            {% for message in messages %}
                <p>{{ message }}</p>
            {% endfor %}
        {% endwith %}

        <form method="POST">
            <input name="sample" placeholder="Biometric identifier" required>
            <button type="submit">Verify Identity</button>
        </form>
    """)


# USER DASHBOARD

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template("dashboard.html")


# ADMIN DASHBOARD

@app.route("/admin")
@role_required("admin")
def admin():

    users = User.query.all()

    return render_template(
        "admin.html",
        users=users
    )


# LOGOUT

@app.route("/logout")
@login_required
def logout():

    logout_user()
    session.clear()

    flash("Logged out successfully.")

    return redirect(url_for("login"))


# ACCESS DENIED

@app.errorhandler(403)
def forbidden(error):

    return "Access denied: Admin permission required.", 403


# RUN APPLICATION

if __name__ == "__main__":
    app.run(debug=True)
