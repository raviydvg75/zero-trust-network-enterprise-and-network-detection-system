import hashlib
import hmac
import secrets


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return salt, digest


def verify_password(password, salt, expected_digest):
    _, digest = hash_password(password, salt)
    return hmac.compare_digest(digest, expected_digest)
