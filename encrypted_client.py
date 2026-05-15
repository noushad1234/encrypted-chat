#!/usr/bin/env python3
"""
encrypted_client.py

End-to-end encrypted chat client.

Protocol:
  - Ed25519  : long-term identity key (sign)
  - X25519   : ephemeral DH key per session (forward secrecy)
  - HKDF-SHA256 : derive ChaCha20-Poly1305 key from DH shared secret
  - ChaCha20-Poly1305 : AEAD encryption of every message
  - TOFU     : trust-on-first-use fingerprint store

Usage:
  python3 encrypted_client.py <host> <port>
"""

import socket, threading, sys, os, json, base64, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519  import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf           import HKDF
from cryptography.hazmat.primitives.hashes             import SHA256
from cryptography.hazmat.primitives.ciphers.aead       import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization      import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption,
    load_pem_private_key
)
from cryptography.exceptions import InvalidSignature

KEYS_DIR   = os.path.expanduser("~/.encrypted_chat/keys")
TOFU_FILE  = os.path.expanduser("~/.encrypted_chat/known_keys.json")

# ── Key management ────────────────────────────────────────────────────────────

def ensure_dirs():
    os.makedirs(KEYS_DIR, exist_ok=True)

def load_or_generate_identity(username: str):
    """Load Ed25519 private key from disk, or generate + save a new one."""
    path = os.path.join(KEYS_DIR, f"{username}_ed25519.pem")
    if os.path.exists(path):
        with open(path, "rb") as f:
            priv = load_pem_private_key(f.read(), password=None)
        print(f"[Crypto] Loaded existing identity key for {username}")
    else:
        priv = Ed25519PrivateKey.generate()
        pem  = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        with open(path, "wb") as f:
            f.write(pem)
        print(f"[Crypto] Generated new identity key for {username}")
    return priv

def pub_bytes(key) -> bytes:
    """Serialize any public key to raw bytes."""
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)

def fingerprint(pub: bytes) -> str:
    """SHA-256 fingerprint, shown as hex for TOFU display."""
    return hashlib.sha256(pub).hexdigest()[:16]

# ── TOFU store ────────────────────────────────────────────────────────────────

def load_tofu() -> dict:
    if os.path.exists(TOFU_FILE):
        with open(TOFU_FILE) as f:
            return json.load(f)
    return {}

def save_tofu(store: dict):
    with open(TOFU_FILE, "w") as f:
        json.dump(store, f, indent=2)

def tofu_check(username: str, pub: bytes) -> bool:
    """
    Return True if key is trusted (new or matches stored).
    Warn loudly and return False on mismatch.
    """
    store = load_tofu()
    fp    = fingerprint(pub)
    b64   = base64.b64encode(pub).decode()
    if username not in store:
        store[username] = b64
        save_tofu(store)
        print(f"[TOFU] Saved key for {username}: {fp}")
        return True
    stored = base64.b64decode(store[username])
    if stored == pub:
        print(f"[TOFU] Key verified for {username}: {fp}")
        return True
    print(f"\n[!!!] KEY MISMATCH for {username}!")
    print(f"[!!!] Expected : {fingerprint(stored)}")
    print(f"[!!!] Got      : {fp}")
    print("[!!!] Possible man-in-the-middle attack. Aborting session.\n")
    return False

# ── Handshake ─────────────────────────────────────────────────────────────────

def do_handshake(sock: socket.socket, conn_file,
                 my_username: str, peer_username: str,
                 identity_priv: Ed25519PrivateKey) -> ChaCha20Poly1305 | None:
    """
    Authenticated ECDH handshake.
    Returns a ready ChaCha20Poly1305 cipher, or None on failure.
    """
    # 1. Generate ephemeral X25519 key pair for this session
    eph_priv = X25519PrivateKey.generate()
    eph_pub  = pub_bytes(eph_priv.public_key())
    id_pub   = pub_bytes(identity_priv.public_key())

    # 2. Sign  (eph_pub || peer_username)  with our identity key
    #    This binds "who I claim to be talking to" to the DH key
    sig = identity_priv.sign(eph_pub + peer_username.encode())

    # 3. Build our HELLO payload and send via relay MSG
    payload = json.dumps({
        "id_pub":  base64.b64encode(id_pub).decode(),
        "eph_pub": base64.b64encode(eph_pub).decode(),
        "sig":     base64.b64encode(sig).decode(),
    })
    sock.sendall(f"MSG {peer_username} HANDSHAKE {payload}\n".encode())

    # 4. Wait for peer's HANDSHAKE reply (skip non-handshake lines)
    peer_payload = None
    for line in conn_file:
        line = line.strip()
        if line.startswith(f"FROM {peer_username} HANDSHAKE "):
            peer_payload = line[len(f"FROM {peer_username} HANDSHAKE "):]
            break
        # Show other server messages (INFO, etc.) but keep waiting
        if line:
            print(f"\n{line}\n> ", end="", flush=True)

    if peer_payload is None:
        print("[Crypto] Handshake timed out.")
        return None

    data = json.loads(peer_payload)
    peer_id_pub  = base64.b64decode(data["id_pub"])
    peer_eph_pub = base64.b64decode(data["eph_pub"])
    peer_sig     = base64.b64decode(data["sig"])

    # 5. TOFU check on peer's long-term identity key
    if not tofu_check(peer_username, peer_id_pub):
        return None

    # 6. Verify peer's signature: they signed (their_eph_pub || our_username)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    try:
        peer_pub_key = Ed25519PublicKey.from_public_bytes(peer_id_pub)
        peer_pub_key.verify(peer_sig, peer_eph_pub + my_username.encode())
        print(f"[Crypto] Signature verified for {peer_username}")
    except InvalidSignature:
        print(f"[Crypto] BAD SIGNATURE from {peer_username}! Aborting.")
        return None

    # 7. ECDH: compute shared secret
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    peer_x_pub   = X25519PublicKey.from_public_bytes(peer_eph_pub)
    shared_secret = eph_priv.exchange(peer_x_pub)

    # 8. HKDF: derive a 32-byte key
    #    Use both usernames sorted so both sides derive the same info string
    info = "-".join(sorted([my_username, peer_username])).encode()
    hkdf = HKDF(algorithm=SHA256(), length=32, salt=None, info=info)
    session_key = hkdf.derive(shared_secret)

    print(f"[Crypto] Session key established with {peer_username}")
    return ChaCha20Poly1305(session_key)

# ── Encrypt / Decrypt ─────────────────────────────────────────────────────────

def encrypt_msg(cipher: ChaCha20Poly1305, plaintext: str) -> str:
    """Encrypt and return base64(nonce + ciphertext)."""
    nonce = os.urandom(12)
    ct    = cipher.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()

def decrypt_msg(cipher: ChaCha20Poly1305, b64: str) -> str | None:
    """Decrypt base64(nonce + ciphertext). Returns None on auth failure."""
    try:
        raw   = base64.b64decode(b64)
        nonce = raw[:12]
        ct    = raw[12:]
        return cipher.decrypt(nonce, ct, None).decode()
    except Exception:
        return None

# ── Network threads ───────────────────────────────────────────────────────────

def recv_loop(sock: socket.socket, state: dict):
    """
    Background thread: read lines from server.
    If a secure session is active, decrypt MSG lines.
    """
    try:
        conn_file = sock.makefile("r", encoding="utf-8")
        for line in conn_file:
            line = line.rstrip("\n")
            cipher = state.get("cipher")
            peer   = state.get("peer")

            if cipher and peer and line.startswith(f"FROM {peer} "):
                payload = line[len(f"FROM {peer} "):]
                if payload.startswith("HANDSHAKE "):
                    # Already handled in handshake thread; queue it
                    state.setdefault("hs_queue", []).append(line)
                    continue
                plain = decrypt_msg(cipher, payload)
                if plain is None:
                    print(f"\n[!!!] Decryption FAILED — message may be tampered!")
                else:
                    print(f"\n{peer}: {plain}")
            else:
                print(f"\n{line}")
            print("> ", end="", flush=True)
    except Exception as e:
        print(f"\n[System] Receive error: {e}")
    finally:
        print("\n[System] Disconnected.")
        sock.close()

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 encrypted_client.py <host> <port>")
        sys.exit(1)

    ensure_dirs()

    host = sys.argv[1]
    port = int(sys.argv[2])

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print(f"[System] Connecting to {host}:{port} ...")
    sock.connect((host, port))
    print("[System] Connected.")

    conn_file = sock.makefile("r", encoding="utf-8")

    # Read welcome banner
    for _ in range(2):
        print(conn_file.readline().strip())

    # Register
    username = input("Enter username: ").strip()
    identity_priv = load_or_generate_identity(username)
    sock.sendall(f"REGISTER {username}\n".encode())
    print(conn_file.readline().strip())   # INFO Registered as ...

    state = {"cipher": None, "peer": None}

    # Start receive thread
    t = threading.Thread(target=recv_loop, args=(sock, state), daemon=True)
    t.start()

    print("\nCommands:")
    print("  LIST                  — see who is online")
    print("  SECURE <user>         — start encrypted session")
    print("  MSG <user> <text>     — send encrypted message (after SECURE)")
    print("  QUIT\n")

    try:
        while True:
            raw = input("> ").strip()
            if not raw:
                continue

            parts = raw.split(maxsplit=2)
            cmd   = parts[0].upper()

            if cmd == "QUIT":
                sock.sendall(b"QUIT\n")
                break

            elif cmd == "LIST":
                sock.sendall(b"LIST\n")

            elif cmd == "SECURE":
                if len(parts) < 2:
                    print("Usage: SECURE <username>")
                    continue
                peer = parts[1]
                state["peer"] = peer
                print(f"[Crypto] Starting handshake with {peer}...")

                # Temporarily use conn_file directly for handshake
                # (recv thread is running but we read hs_queue after)
                cipher = do_handshake(sock, conn_file, username, peer, identity_priv)
                if cipher:
                    state["cipher"] = cipher
                    print(f"[Crypto] Secure session with {peer} is ready! Start chatting.")
                else:
                    state["peer"] = None
                    print("[Crypto] Handshake failed.")

            elif cmd == "MSG":
                if len(parts) < 3:
                    print("Usage: MSG <user> <message>")
                    continue
                recipient, text = parts[1], parts[2]
                cipher = state.get("cipher")
                if cipher and state.get("peer") == recipient:
                    ct = encrypt_msg(cipher, text)
                    sock.sendall(f"MSG {recipient} {ct}\n".encode())
                else:
                    # No secure session — warn user
                    print(f"[!] No secure session with {recipient}. Use SECURE {recipient} first.")

            else:
                sock.sendall((raw + "\n").encode())

    except (EOFError, KeyboardInterrupt):
        try:
            sock.sendall(b"QUIT\n")
        except Exception:
            pass

if __name__ == "__main__":
    main()
