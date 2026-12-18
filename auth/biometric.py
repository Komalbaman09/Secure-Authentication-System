
import hashlib
import hmac


def create_biometric_template(sample):
    return hashlib.sha256(
        sample.strip().encode("utf-8")
    ).hexdigest()


def verify_biometric(sample, stored_template):
    submitted_template = create_biometric_template(sample)

    return hmac.compare_digest(
        submitted_template,
        stored_template
    )
