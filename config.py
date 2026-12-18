
import os

class Config:
    SECRET_KEY = os.environ.get(
        "SECRET_KEY", "development-secret-key-change-before-deployment"
    )
    SQLALCHEMY_DATABASE_URI = "sqlite:///authentication.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION = 300
