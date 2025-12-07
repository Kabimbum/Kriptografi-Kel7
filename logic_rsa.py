# logic_rsa.py
import time, struct
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

def now(): return time.perf_counter()

ALLOWED_RSA_SIZES = [1024, 2048, 3072, 4096]

def generate_rsa_key(bits=2048):
    if bits not in ALLOWED_RSA_SIZES:
        raise ValueError("Unsupported RSA size")
    t0 = now()
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return priv, now() - t0

def rsa_private_to_pem(priv):
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

def rsa_public_to_pem(priv):
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def rsa_load_private(pem_bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)

def rsa_load_public(pem_bytes):
    return serialization.load_pem_public_key(pem_bytes)

def rsa_max_plaintext_size_from_public(pubkey):
    # OAEP-SHA256 limit: key_bytes - 2*hLen - 2 (hLen=32)
    key_bits = pubkey.key_size
    key_bytes = key_bits // 8
    hlen = 32
    return key_bytes - 2*hlen - 2

def rsa_encrypt_direct_with_pub(pubkey, plaintext: bytes):
    max_size = rsa_max_plaintext_size_from_public(pubkey)
    if len(plaintext) > max_size:
        raise ValueError(f"Plaintext too large for direct RSA-OAEP with this key (max {max_size} bytes).")
    t0 = now()
    ct = pubkey.encrypt(
        plaintext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(),
                     label=None)
    )
    return ct, now() - t0

def rsa_decrypt_direct_with_priv(privkey, ciphertext: bytes):
    t0 = now()
    pt = privkey.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(),
                     label=None)
    )
    return pt, now() - t0

# Also allow encrypt with private and decrypt with public (unconventional: used for "private-key encrypt" demos)
def rsa_encrypt_with_private(privkey, plaintext: bytes):
    # This is actually signature-like (raw RSA encrypt with private isn't supported by high-level API).
    # We emulate by using private_key.sign with PKCS1v15 or PSS? But user asked "encrypt with private" to allow reverse.
    # The safer approach: for "private encrypt" we will treat as signing (RSA-PSS) and return signature (base64) as demo.
    raise NotImplementedError("Direct 'private-key encryption' is ambiguous; use signing APIs if you need authenticity.")
