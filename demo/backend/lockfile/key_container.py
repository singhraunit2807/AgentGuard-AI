"""Password-encrypted local key container; no automatic storage or network access.

The trusted local UI must supply the password and pin the public-key fingerprint
outside the skill package. No password or private key is stored by this module.
"""
import hashlib
import hmac
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

def fingerprint(public_key):
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("Expected Ed25519 public key")
    return hashlib.sha256(public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()

def password_bytes(password):
    if type(password) is not bytes or not 16 <= len(password) <= 256:
        raise ValueError("A strong locally supplied password is required")
    return password

def protect_key(key, password):
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key")
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password_bytes(password)))

def unlock_key(encrypted, password, expected_fingerprint):
    if type(encrypted) is not bytes or not 1 <= len(encrypted) <= 4096 or not encrypted.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise ValueError("Invalid encrypted key container")
    if type(expected_fingerprint) is not str or not re.fullmatch("[a-f0-9]{64}", expected_fingerprint):
        raise ValueError("Trusted key fingerprint required")
    key = serialization.load_pem_private_key(encrypted, password_bytes(password))
    if not isinstance(key, Ed25519PrivateKey) or not hmac.compare_digest(fingerprint(key.public_key()), expected_fingerprint):
        raise ValueError("Signing key identity mismatch")
    return key
