
from flask import Blueprint, redirect, url_for, session, flash
from flask_login import login_user
from database import db
from security.password_security import hash_password

oauth_bp = Blueprint("oauth", __name__)


@oauth_bp.route("/demo")
def oauth_demo():
    # Generate a unique state value for this demonstration
    import secrets
    state = secrets.token_urlsafe(16)
    session["oauth_state"] = state

    return redirect(
        url_for("oauth.mock_provider", state=state)
    )


@oauth_bp.route("/mock-provider")
def mock_provider():
    state = session.get("oauth_state")
    received_state = __import__("flask").request.args.get("state")

    if not state or state != received_state:
        flash("OAuth state validation failed.")
        return redirect(url_for("login"))

    # Simulated authorization response
    return redirect(
        url_for("oauth.callback", code="demo_auth_code", state=state)
    )


@oauth_bp.route("/callback")
def callback():
    from app import User

    expected_state = session.pop("oauth_state", None)
    received_state = __import__("flask").request.args.get("state")
    code = __import__("flask").request.args.get("code")

    if not expected_state or expected_state != received_state or not code:
        flash("OAuth authorization failed.")
        return redirect(url_for("login"))

    # Simulated token exchange and user identity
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
    flash("Simulated OAuth 2.0 authentication successful.")
    return redirect(url_for("dashboard"))

