
import pyotp
import qrcode


def generate_mfa_secret():
    return pyotp.random_base32()


def generate_qr_code(username, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="Secure Authentication System"
    )

    image = qrcode.make(uri)
    image.save("screenshots/mfa_qr.png")

    return uri


def verify_mfa_code(secret, code):
    totp = pyotp.TOTP(secret)

    return totp.verify(code, valid_window=0)
