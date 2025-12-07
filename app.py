# app.py
import os, base64, io
from flask import Flask, render_template, request, jsonify, flash, redirect, url_for, send_file
from logic_rsa import (
    generate_rsa_key, rsa_private_to_pem, rsa_public_to_pem,
    rsa_load_private, rsa_load_public, rsa_encrypt_direct_with_pub, rsa_decrypt_direct_with_priv, ALLOWED_RSA_SIZES
)
from logic_ecc import (
    generate_ecc_key, ecc_private_to_pem, ecc_public_to_pem,
    ecc_load_private, ecc_load_public, ecc_encrypt_with_static_keys, ecc_decrypt_with_static_keys, CURVE_MAP
)
app = Flask(__name__)
app.secret_key = os.urandom(16)

# ephemeral storage (demo only)
state = {
    "rsa_priv": None,
    "rsa_pub": None,
    "ecc_pair1_priv": None,
    "ecc_pair1_pub": None,
    "ecc_pair2_priv": None,
    "ecc_pair2_pub": None
}

@app.route("/")
def index():
    return render_template("index.html", rsa_sizes=ALLOWED_RSA_SIZES, ecc_curves=list(CURVE_MAP.keys()))

# ---- RSA endpoints ----
@app.route("/rsa/generate", methods=["POST"])
def rsa_generate():
    size = int(request.form.get("size", 2048))
    priv, t = generate_rsa_key(size)
    state["rsa_priv"] = priv
    state["rsa_pub"] = priv.public_key()
    return jsonify({
        "private_pem": rsa_private_to_pem(priv).decode(),
        "public_pem": rsa_public_to_pem(priv).decode(),
        "time": t
    })

@app.route("/rsa/load", methods=["POST"])
def rsa_load():
    # file or pasted pem
    pemfile = request.files.get("pem")
    textpem = request.form.get("pem_text", None)
    data = None
    try:
        if pemfile:
            data = pemfile.read()
        elif textpem:
            data = textpem.encode()
        else:
            return {"error":"no pem provided"}, 400
        # try load private
        try:
            priv = rsa_load_private(data)
            state["rsa_priv"] = priv
            state["rsa_pub"] = priv.public_key()
            return {"status":"private loaded", "public_pem": rsa_public_to_pem(priv).decode()}
        except Exception:
            pub = rsa_load_public(data)
            state["rsa_priv"] = None
            state["rsa_pub"] = pub
            return {"status":"public loaded"}
    except Exception as e:
        return {"error": str(e)}, 400

@app.route("/rsa/encrypt", methods=["POST"])
def rsa_encrypt():
    b64_out = None
    key_choice = request.form.get("key_choice", "public")  # allow selecting but we enforce public-only for encryption
    text = request.form.get("plaintext", "").encode()
    # if user supplied a manual public PEM instead of generating/loading, accept that
    manual_pem = request.form.get("manual_pem")
    try:
        if manual_pem:
            pub = rsa_load_public(manual_pem.encode())
        else:
            pub = state.get("rsa_pub")
        if pub is None:
            return {"error":"no public key available. generate or load public key first."}, 400
        ct, t = rsa_encrypt_direct_with_pub(pub, text)
        b64 = base64.b64encode(ct).decode()
        return {"cipher_b64": b64, "time": t}
    except Exception as e:
        return {"error": str(e)}, 400

@app.route("/rsa/decrypt", methods=["POST"])
def rsa_decrypt():
    b64 = request.form.get("cipher_b64", "")
    try:
        data = base64.b64decode(b64)
    except Exception:
        return {"error":"invalid base64"}, 400
    # prefer manual private PEM if provided
    manual_pem = request.form.get("manual_pem")
    try:
        if manual_pem:
            priv = rsa_load_private(manual_pem.encode())
        else:
            priv = state.get("rsa_priv")
        if priv is None:
            return {"error":"no private key available. generate or load private key first."}, 400
        pt, t = rsa_decrypt_direct_with_priv(priv, data)
        return {"plaintext": pt.decode(errors="replace"), "time": t}
    except Exception as e:
        return {"error": str(e)}, 400

# ---- ECC endpoints ----
@app.route("/ecc/generate", methods=["POST"])
def ecc_generate():
    curve = request.form.get("curve", "P-256")
    which = request.form.get("which", "pair1")  # pair1 or pair2
    priv, t = generate_ecc_key(curve)
    pub = priv.public_key()
    if which == "pair1":
        state["ecc_pair1_priv"] = priv
        state["ecc_pair1_pub"] = pub
    else:
        state["ecc_pair2_priv"] = priv
        state["ecc_pair2_pub"] = pub
    return {
        "private_pem": ecc_private_to_pem(priv).decode(),
        "public_pem": ecc_public_to_pem(priv).decode(),
        "time": t,
        "which": which
    }

@app.route("/ecc/load", methods=["POST"])
def ecc_load():
    which = request.form.get("which", "pair1")
    pemfile = request.files.get("pem")
    textpem = request.form.get("pem_text", None)
    data = None
    try:
        if pemfile:
            data = pemfile.read()
        elif textpem:
            data = textpem.encode()
        else:
            return {"error":"no pem provided"}, 400
        # try private then public
        try:
            priv = ecc_load_private(data)
            pub = priv.public_key()
            if which == "pair1":
                state["ecc_pair1_priv"], state["ecc_pair1_pub"] = priv, pub
            else:
                state["ecc_pair2_priv"], state["ecc_pair2_pub"] = priv, pub
            return {"status":"private loaded", "which":which}
        except Exception:
            pub = ecc_load_public(data)
            if which == "pair1":
                state["ecc_pair1_priv"], state["ecc_pair1_pub"] = None, pub
            else:
                state["ecc_pair2_priv"], state["ecc_pair2_pub"] = None, pub
            return {"status":"public loaded", "which":which}
    except Exception as e:
        return {"error": str(e)}, 400

@app.route("/ecc/encrypt", methods=["POST"])
def ecc_encrypt_route():
    # encryption uses pair1 private + pair2 public
    manual_pair1_priv = request.form.get("pair1_priv_pem")
    manual_pair2_pub = request.form.get("pair2_pub_pem")
    plaintext = request.form.get("plaintext", "").encode()
    try:
        if manual_pair1_priv:
            pair1_priv = ecc_load_private(manual_pair1_priv.encode())
        else:
            pair1_priv = state.get("ecc_pair1_priv")
        if manual_pair2_pub:
            pair2_pub = ecc_load_public(manual_pair2_pub.encode())
        else:
            pair2_pub = state.get("ecc_pair2_pub")
        if pair1_priv is None or pair2_pub is None:
            return {"error":"both Pair1 private and Pair2 public must be available (generate or load)."}, 400
        pkg, t = ecc_encrypt_with_static_keys(pair1_priv, pair2_pub, plaintext)
        return {"cipher_b64": base64.b64encode(pkg).decode(), "time": t}
    except Exception as e:
        return {"error": str(e)}, 400

@app.route("/ecc/decrypt", methods=["POST"])
def ecc_decrypt_route():
    manual_pair2_priv = request.form.get("pair2_priv_pem")
    manual_pair1_pub = request.form.get("pair1_pub_pem")
    b64 = request.form.get("cipher_b64", "")
    try:
        pkg = base64.b64decode(b64)
    except Exception:
        return {"error":"invalid base64"}, 400
    try:
        if manual_pair2_priv:
            pair2_priv = ecc_load_private(manual_pair2_priv.encode())
        else:
            pair2_priv = state.get("ecc_pair2_priv")
        if manual_pair1_pub:
            pair1_pub = ecc_load_public(manual_pair1_pub.encode())
        else:
            pair1_pub = state.get("ecc_pair1_pub")
        if pair2_priv is None or pair1_pub is None:
            return {"error":"both Pair2 private and Pair1 public must be available."}, 400
        pt, t = ecc_decrypt_with_static_keys(pair2_priv, pair1_pub, pkg)
        return {"plaintext": pt.decode(errors="replace"), "time": t}
    except Exception as e:
        return {"error": str(e)}, 400

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
