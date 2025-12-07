# logic_ecc.py
import os, time, struct
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def now(): return time.perf_counter()

CURVE_MAP = {
    "P-256": ec.SECP256R1(),
    "P-384": ec.SECP384R1(),
    "P-521": ec.SECP521R1()
}

def generate_ecc_key(curve_name="P-256"):
    curve = CURVE_MAP.get(curve_name, ec.SECP256R1())
    t0 = now()
    priv = ec.generate_private_key(curve)
    return priv, now() - t0

def ecc_private_to_pem(priv):
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

def ecc_public_to_pem(priv):
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def ecc_load_private(pem_bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)

def ecc_load_public(pem_bytes):
    return serialization.load_pem_public_key(pem_bytes)

def _derive_shared_key(priv, peer_pub):
    # ECDH -> HKDF-SHA256 -> 32 bytes key
    shared = priv.exchange(ec.ECDH(), peer_pub)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'ecdh-derived-key').derive(shared)
    return key

# Encrypt using Pair1 private + Pair2 public --> symmetric key
# package: [12B nonce][ciphertext (includes tag)]
def ecc_encrypt_with_static_keys(sender_priv, recipient_pub, plaintext: bytes):
    t0 = now()
    key = _derive_shared_key(sender_priv, recipient_pub)
    aes = AESGCM(key)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, plaintext, None)
    package = nonce + ct
    return package, now() - t0

# Decrypt using recipient_priv + sender_pub
def ecc_decrypt_with_static_keys(recipient_priv, sender_pub, package: bytes):
    t0 = now()
    if len(package) < 12:
        raise ValueError("Invalid ECC package")
    nonce = package[:12]
    ct = package[12:]
    key = _derive_shared_key(recipient_priv, sender_pub)
    aes = AESGCM(key)
    pt = aes.decrypt(nonce, ct, None)
    return pt, now() - t0
