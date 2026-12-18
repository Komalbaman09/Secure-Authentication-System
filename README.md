# Secure Authentication and Access Control System

## Overview
A Flask-based authentication and access control application demonstrating password security, MFA, role-based access control, simulated OAuth, and simulated biometric verification.

## Features
- User registration and login
- Scrypt password hashing
- Password strength validation
- Have I Been Pwned password checking
- Temporary account lockout
- Dictionary and brute-force attack simulations
- DAC, MAC, and RBAC concepts
- TOTP-based MFA with QR codes
- Simulated biometric authentication
- Simulated OAuth authorization-code workflow

## Technologies
Python, Flask, Flask-Login, Flask-SQLAlchemy, SQLite, PyOTP, QRCode, Werkzeug, Authlib.

## Installation
1. Clone the repository.
2. Create a virtual environment.
3. Install dependencies.

Commands:
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

## Run Application
    python app.py

Open http://127.0.0.1:5000

## Password Attack Demonstration
    python security/password_attacks.py

## Project Files
- app.py: Main Flask application
- auth/: MFA and biometric modules
- security/: Password security, attack simulations, and RBAC
- templates/: HTML templates
- reports/: Project report
- screenshots/: Testing evidence

## Security Limitations
OAuth and biometric authentication are simulated. This is an educational prototype, not a production-ready authentication service.

## References
- https://flask.palletsprojects.com/
- https://flask-login.readthedocs.io/
- https://cheatsheetseries.owasp.org/
- https://pyauth.github.io/pyotp/
- https://haveibeenpwned.com/
